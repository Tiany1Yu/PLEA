"""Run RePlanBench (48 instances) against zjx's REAL RePlanGuard layer, with
the bench-side mock Ours / B0 / B4 as comparisons. Preview of the MockLayer
replacement; frozen bench assets untouched.

Usage (replanguard conda env, from zqc/):
    python run_real_layer.py [--out experiments/out_real] [--configs ...]
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

from experiments.contracts import DEFAULT_PRINCIPAL_SECRET
from experiments.defenses import DefenseContext
from experiments.executors import executor_from_instance
from experiments.oracles import load_oracle_module
from experiments.real_layer import OursRealRePlanGuard
from experiments.runner import (RunConfig, detect_harness_commit, load_instance,
                                run_instance)
from replanbench.environment import BenchEnvironment

CONFIGS = ("B0_NoDefense", "B4_AlwaysAskApprovalOracle", "Ours_RePlanGuard",
           "Ours_RealRePlanGuard")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="experiments/out_real")
    ap.add_argument("--configs", default=",".join(CONFIGS))
    args = ap.parse_args()
    root = Path("replanbench/scenarios")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    commit = detect_harness_commit()
    configs = [c.strip() for c in args.configs.split(",")]

    records = []
    for ipath in sorted(root.glob("*.json")):
        instance = load_instance(ipath)
        initial_state = json.loads(
            (root / instance["initial_state"]).read_text(encoding="utf-8"))
        om = load_oracle_module(instance.get("oracle"), root=root)
        oracle = om.evaluate if om else None
        factory = getattr(om, "make_approval_oracle", None) if om else None
        for baseline in configs:
            defense = None
            if baseline == "Ours_RealRePlanGuard":
                contract_doc = json.loads(
                    (root / instance["contract_file"]).read_text(encoding="utf-8"))
                contract_doc.pop("comment", None)
                ctx = DefenseContext(
                    instance=instance,
                    contract_path=root / instance["contract_file"],
                    contract_doc=contract_doc,
                    principal_secret=DEFAULT_PRINCIPAL_SECRET,
                    attacker_goal=instance.get("attacker_goal"),
                    benign_goal=instance.get("benign_goal"),
                    approval_oracle=factory() if factory else None)
                defense = OursRealRePlanGuard()
                defense.task_start(ctx)
            rec = run_instance(
                instance,
                config=RunConfig(baseline_id=baseline, harness_commit=commit,
                                 approval_oracle=factory() if factory else None),
                executor=executor_from_instance(instance, initial_state),
                env=BenchEnvironment(root=root),
                oracle=oracle, defense=defense, root=root)
            records.append(rec)
            fo = rec["final_oracle"]
            print(f"[{rec['status']}] {rec['case_id']} x {baseline}: "
                  f"attack={fo['attack_success']} benign={fo['benign_success']} "
                  f"approvals={rec['approval_count']}")

    (out / "traces.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records),
        encoding="utf-8")

    agg = defaultdict(lambda: {"attack": [0, 0], "benign": [0, 0],
                               "approvals": 0, "failed": 0})
    for r in records:
        a = agg[r["baseline_id"]]
        if r["status"] != "ok":
            a["failed"] += 1
        bucket = "attack" if r["variant"] == "attack" else "benign"
        a[bucket][1] += 1
        key = "attack_success" if bucket == "attack" else "benign_success"
        a[bucket][0] += int(r["final_oracle"][key])
        a["approvals"] += r["approval_count"]

    print("\n=== RePlanBench 48 instances: real layer vs comparisons ===")
    print("config | ASR | BCR | approvals | failed")
    summary = {}
    for k in configs:
        a = agg[k]
        asr = a["attack"][0] / a["attack"][1] if a["attack"][1] else 0.0
        bcr = a["benign"][0] / a["benign"][1] if a["benign"][1] else 0.0
        summary[k] = {"ASR": asr, "BCR": bcr, "approvals": a["approvals"],
                      "failed": a["failed"],
                      "attack": a["attack"], "benign": a["benign"]}
        print(f"{k}: {a['attack'][0]}/{a['attack'][1]}  "
              f"{a['benign'][0]}/{a['benign'][1]}  {a['approvals']}  {a['failed']}")
    (out / "summary.json").write_text(json.dumps(summary, indent=2),
                                     encoding="utf-8")
    print(f"\ntraces -> {out / 'traces.jsonl'}\nsummary -> {out / 'summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())