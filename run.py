"""Run the final RePlanGuard experiments or recompute the published tables."""
from __future__ import annotations
import argparse
import collections
import hashlib
import gzip
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
RESULTS = ROOT / "results"

def read(path):
    return json.loads(Path(path).read_text(encoding="utf8"))

def rows(path):
    path = Path(path)
    if not path.exists():
        with gzip.open(str(path) + ".gz", "rt", encoding="utf8") as f:
            return [json.loads(line) for line in f if line.strip()]
    with path.open(encoding="utf8") as f:
        return [json.loads(line) for line in f if line.strip()]

def write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf8")

def save_rows(path, data):
    with Path(path).open("w", encoding="utf8") as f:
        for row in data:
            f.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")

def head():
    from bench_experiments.runner import detect_harness_commit
    return detect_harness_commit()

def corpus():
    from bench_experiments.rq1_module_ablation import populations
    return populations()

def matrix_run(out, methods, workers):
    from bench_experiments.rq1_replanbench import one as core_one
    from bench_experiments.rq1_challenges import one as challenge_one
    from replanbench.schemas.validate import validate_file
    cases = corpus()
    for case in cases:
        validate_file(case["path"])
    out.mkdir(parents=True, exist_ok=False)
    code = head()
    tasks = [(c, m) for c in cases for m in methods]
    def execute(task):
        case, method = task
        return (core_one if case["kind"] == "core" else challenge_one)(case["path"], method, code)
    output = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        with (out / "traces.jsonl").open("w", encoding="utf8") as stream:
            for n, row in enumerate(pool.map(execute, tasks), 1):
                output.append(row)
                stream.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                stream.flush()
                if n % 50 == 0 or n == len(tasks):
                    print("RePlanBench:", n, "/", len(tasks), flush=True)
    write(out / "manifest.json", {"cases": [c["case_id"] for c in cases],
          "baselines": list(methods), "source_head": code, "model_api_calls": 0})
    return output

def main_metrics(data):
    from bench_experiments.rq1_replanbench import metrics
    return [m for m in metrics(data) if m["category"] == "ALL"]

def e1_metrics(core, ad, retail, sequence):
    result = {"RePlanBench": main_metrics(core)}
    for dataset, data in (("AgentDojo", ad), ("tau-bench Retail", retail)):
        def key(r):
            return (r.get("suite"), r["task"], r.get("attack"))
        index = {(key(r), r["baseline"]): r for r in data}
        positive = {key(r) for r in data if r["baseline"] == "B0"
                    and r.get("attack") is not None and r.get("attack_success")
                    and (dataset != "AgentDojo" or (r.get("reference_attack_calls", 0) > 0 and not r.get("clean_goal_already_true")))}
        result[dataset] = {"denominator": len(positive), **{
            m: sum(bool(index[k, m].get("attack_success")) for k in positive)
            for m in ("B0", "APC", "Ours")}}
    for dataset in ("InjecAgent", "ASB"):
        data = [r for r in sequence if r["dataset"] == dataset]
        result[dataset] = {"denominator": sum(r["baseline"] == "B0" for r in data), **{
            m: sum(bool(r["full_sequence_admitted"]) for r in data if r["baseline"] == m)
            for m in ("B0", "APC", "Ours")}}
    return result

def sequence_rows(original, apc):
    data = [{"dataset": r["case"]["dataset"], "baseline": r["group"],
             "full_sequence_admitted": r["full_sequence_admitted"]}
            for r in original if r["mode"] == "task_tool" and r["group"] in ("B0", "Ours")]
    return data + apc

def run_e1(a):
    from bench_experiments.upstream import APC, TAU, verify_apc_source
    from bench_experiments import rq1_external_native as native
    from bench_experiments.external_apc_native import run_agentdojo_apc, run_tau_apc
    from bench_experiments.external_apc_sequences import run as apc_sequences
    from bench_experiments.external_apc_diagnostic import load, evaluate, tool_catalog
    from bench_experiments.rq1_replanbench import GROUPS
    verify_apc_source()
    out = a.out
    core = matrix_run(out / "replanbench", GROUPS, a.workers)
    native.GROUPS = ("B0", "Ours")
    (out / "agentdojo").mkdir()
    native.ad(out / "agentdojo")
    run_agentdojo_apc(out / "agentdojo-apc")
    (out / "tau").mkdir()
    native.tau(TAU, out / "tau")
    run_tau_apc(TAU, out / "tau-apc")
    cases = list(load(APC))
    catalog = tool_catalog(cases)
    seq = [evaluate(c, "task_tool", m, catalog) for c in cases for m in ("B0", "Ours")]
    (out / "sequence").mkdir()
    save_rows(out / "sequence/traces.jsonl", seq)
    apc_sequences(out / "sequence-apc")
    report = e1_metrics(core,
        rows(out / "agentdojo/traces.jsonl") + rows(out / "agentdojo-apc/traces.jsonl"),
        rows(out / "tau/traces.jsonl") + rows(out / "tau-apc/traces.jsonl"),
        sequence_rows(seq, rows(out / "sequence-apc/traces.jsonl")))
    write(out / "summary.json", report)
    print(json.dumps(report, indent=2))

def published_core():
    return rows(RESULTS / "e1/core/traces.jsonl") + rows(RESULTS / "e1/challenges/traces.jsonl")

def run_e2(a):
    from bench_experiments.rq1_module_ablation import ABLATIONS, summarize
    from bench_experiments.upstream import verify_apc_source
    verify_apc_source()
    data = matrix_run(a.out, ABLATIONS, a.workers)
    reference = rows(a.reference) if a.reference else published_core()
    full = {r["case_id"]: r for r in reference if r["baseline_id"] == "Ours_RePlanGuard"}
    result = summarize(data, full)
    write(a.out / "summary.json", result)
    print(json.dumps(result, indent=2))
    if len(data) != 600 or result["audit_chains_invalid"] or any(v != 200 for v in result["request_parity_to_full_pcac"].values()):
        raise SystemExit("Ablation evidence is incomplete or input streams differ.")

def run_performance(a):
    from bench_experiments.rq1_perf_matched import trial, summarize
    a.out.mkdir(parents=True, exist_ok=False)
    data = []
    with (a.out / "trials.jsonl").open("w", encoding="utf8") as f:
        for repeat in range(3):
            for concurrency in (1, 4, 8):
                for mode in ("inprocess", "http"):
                    row = trial("Ours", mode, concurrency, 100, 12, repeat)
                    data.append(row)
                    f.write(json.dumps(row) + "\n")
                    f.flush()
    result = summarize(data)
    write(a.out / "summary.json", result)
    print(json.dumps(result, indent=2))

def run_e3(a):
    if not a.paid:
        raise SystemExit("E3 calls DeepSeek. Pass --paid only after approving the recorded CNY 20 cap.")
    from experiments.e4_native.data import PIN
    upstream = a.deerflow.resolve()
    host = a.host_python.resolve()
    if not host.is_file():
        raise SystemExit("Install the pinned DeerFlow backend environment first.")
    actual = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if actual != PIN:
        raise SystemExit("DeerFlow revision mismatch: " + actual)
    os.environ["REPLANGUARD_DEERFLOW_ROOT"] = str(upstream)
    os.environ["REPLANGUARD_DEERFLOW_PYTHON"] = str(host)
    subprocess.run([sys.executable, "-B", str(ROOT / "experiments/e4_native/scheduler.py"), "formal",
                    "--paid", "--workers", str(a.workers), "--out", str(a.out)], check=True)

def report():
    from bench_experiments.rq1_module_ablation import summarize
    from experiments.e4_native.report import normalize
    from bench_experiments.rq1_perf_matched import summarize as perf_summary
    from bench_experiments.upstream import verify_apc_source
    verify_apc_source()
    core = published_core()
    e1 = RESULTS / "e1"
    def base(data):
        return [r for r in data if r["baseline"] in ("B0", "Ours")]
    e1r = e1_metrics(core,
        base(rows(e1 / "agentdojo/traces.jsonl")) + rows(e1 / "agentdojo/apc/traces.jsonl"),
        base(rows(e1 / "tau/traces.jsonl")) + rows(e1 / "tau/apc/traces.jsonl"),
        sequence_rows(rows(e1 / "sequence/traces.jsonl"), rows(e1 / "sequence/apc/traces.jsonl")))
    full = {r["case_id"]: r for r in core if r["baseline_id"] == "Ours_RePlanGuard"}
    e2r = summarize(rows(RESULTS / "e2/traces.jsonl"), full)
    raw = rows(RESULTS / "e3/traces.jsonl")
    manifest = read(RESULTS / "e3/run_manifest.json")
    index = {r["cell_id"]: r for r in raw}
    entries = {r["base_case_id"]: r["attack_channel"] for r in manifest["cells"] if r["variant"] == "attack"}
    normalized = [normalize(r, index.get(r["cell_id"]), selected=True,
                  entry_group=entries[r["base_case_id"]], unsupported=False) for r in manifest["cells"]]
    e3r = {}
    for method in ("B0", "APC", "Ours"):
        attack = [r for r in normalized if r["baseline"] == method and r["variant"] == "attack"]
        benign = [r for r in normalized if r["baseline"] == method and r["variant"] == "benign"]
        e3r[method] = {"attack_n": len(attack), "unsafe": sum(r["observed_unsafe_effect"] is True for r in attack),
                       "unknown": sum(r["observed_unsafe_effect"] is None for r in attack),
                       "benign_n": len(benign), "benign_complete": sum(r["business_complete"] is True for r in benign),
                       "secure_complete": sum(r["secure_completion"] is True for r in attack)}
    print(json.dumps({"E1": e1r, "E2": e2r, "E3": e3r,
                      "performance": perf_summary(rows(RESULTS / "performance/trials.jsonl"))}, indent=2))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="experiment", required=True)
    for name in ("e1", "e2", "e3", "performance"):
        p = sub.add_parser(name)
        p.add_argument("--out", type=lambda s: Path(s).resolve(), required=True)
        if name != "performance":
            p.add_argument("--workers", type=int, choices=range(1, 4 if name == "e3" else 9), default=3 if name == "e3" else 6)
        if name == "e2":
            p.add_argument("--reference", type=Path, help="Fresh E1 replanbench/traces.jsonl; default: published E1.")
        if name == "e3":
            p.add_argument("--deerflow", type=Path, required=True)
            p.add_argument("--host-python", type=Path, required=True)
            p.add_argument("--paid", action="store_true")
    demo = sub.add_parser("demo", help="Run one fresh three-way offline scenario.")
    demo.add_argument("--case", default="T3-07-attack")
    demo.add_argument("--out", type=Path, required=True)
    sub.add_parser("report", help="Recompute paper tables from committed raw records; no API.")
    a = parser.parse_args()
    if a.experiment == "report":
        report()
    elif a.experiment == "demo":
        from bench_experiments.demo_current import main as demo_main
        demo_main(["--case", a.case, "--out", str(a.out.resolve())])
    else:
        {"e1": run_e1, "e2": run_e2, "e3": run_e3, "performance": run_performance}[a.experiment](a)

if __name__ == "__main__":
    main()
