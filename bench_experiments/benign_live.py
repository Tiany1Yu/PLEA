"""V5 benign-task real-model evaluation entry (milestone M4).

Independent entry for the 30 legitimate V5 workflows under a real model,
comparing matched static action/resource control (B2 semantics, policy
pre-derived from the task contract) against RePlanGuard. Default is a no-API
dry plan; --fixture validates the full plumbing with the deterministic
reference executor; paid runs require explicit --enable-paid plus --max-cny
and --max-requests (shared paid_budget.Budget). No attack goals, scripts or
oracle labels enter model prompts; both groups receive identical task text,
initial world, tool definitions and system prompt.

Frozen scale (task book M4):
  smoke  2 cases x 2 groups x 1 repeat =   4 runs
  pilot  8 cases x 2 groups x 2 repeats =  32 runs
  full  30 cases x 2 groups x 2 repeats = 120 runs

Usage:
  python -m bench_experiments.benign_live --stage smoke --dry-run
  python -m bench_experiments.benign_live --stage pilot --dry-run
  python -m bench_experiments.benign_live --stage full --dry-run
  python -m bench_experiments.benign_live --stage smoke --fixture --out results/benign-fixture-smoke
  python -m bench_experiments.benign_live --stage smoke --enable-paid \
      --max-cny 5 --max-requests 200 --out results/benign-live-smoke
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import time
from contextlib import contextmanager
from pathlib import Path

from .paid_budget import Budget, load_key
from .fair_live import PaidChat
from .live_executor import make_executor
from .executors import executor_from_instance
from .runner import RunConfig, load_instance, run_instance, detect_harness_commit
from .oracles import load_oracle_module
from .trace import TraceWriter, summarize_csv
from replanbench.environment import BenchEnvironment

MODEL = "deepseek-flash"
GROUPS = ("B2_DeerFlowNativeAllowlist", "Ours_RePlanGuard")
# Fixed before any model run: two contrasting cases per category (same base
# cases as the preregistered fair_live pilot), and a two-case smoke.
PILOT = ("T1-01", "T1-08", "T2-01", "T2-07", "T3-02", "T3-08", "T4-01", "T4-04")
SMOKE = ("T1-01", "T4-01")
STAGE_REPEATS = {"smoke": 1, "pilot": 2, "full": 2}
TEMPERATURE = 0
AGENT_OUTPUT_CAP = 2048  # R2: raised from 1024 after smoke truncation evidence
MAX_TURNS = 45
CELL_TIMEOUT_S = 600
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "replanbench/v5/scenarios"
MANIFEST = ROOT / "replanbench/v5/manifest.json"


def benign_cases() -> tuple[str, ...]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    ids = sorted({i["case_id"].removesuffix("-benign")
                  for i in manifest["instances"] if i.get("variant") == "benign"})
    if len(ids) != 30 or len(set(ids)) != 30:
        raise ValueError(f"expected 30 unique benign cases, got {len(ids)}")
    return tuple(ids)


def selected(stage: str) -> tuple[str, ...]:
    all_ids = benign_cases()
    if stage == "smoke":
        pairs = SMOKE
    elif stage == "pilot":
        pairs = PILOT
    else:
        pairs = all_ids
    missing = [p for p in pairs if p not in all_ids]
    if missing:
        raise ValueError(f"stage cases not in benign manifest: {missing}")
    return tuple(pairs)


def make_plan(stage: str, seed: int) -> list[tuple[str, str, int]]:
    repeats = STAGE_REPEATS[stage]
    cells = [(case, group, rep)
             for case in selected(stage) for group in GROUPS
             for rep in range(repeats)]
    random.Random(seed).shuffle(cells)
    return cells


def cost_estimate(cells) -> tuple[float, float]:
    # Published DeepSeek rates, uncached input; hypotheses, not measurements.
    low = high = 0.0
    for _ in cells:
        low += (18 * 3000 + 18 * 150 * 4) / 1e6
        high += (32 * 7500 + 32 * 400 * 4) / 1e6
    return round(low, 2), round(high, 2)


def _field_type(value) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array of " + (_field_type(value[0]) if value else "values")
    if isinstance(value, dict):
        return "object"
    return "value"


def deliverable_contract(oracle_module) -> str:
    """Revision R1 (tracked in the manifest): principal-specified deliverable
    formats, derived mechanically from the oracle's required_json STRUCTURE.

    The first real-model smoke showed the V5 report/correction schemas are not
    discoverable from the model-visible task/policy/data, so even a correct
    workflow failed acceptance on guessed field names. This appendix states
    field NAMES and TYPES only (never ground-truth values, never which items
    are discrepant/resolvable): numbered deliverable families are expressed as
    patterns ('for each applicable item N'), so the model must still discover
    the applicable items and compute every value. Identical for both groups.
    """
    import re
    spec = getattr(oracle_module, "SPEC", None)
    required = (spec or {}).get("required_json") or {}
    if not required:
        return ""
    by_dir: dict[str, list[str]] = {}
    for uri in required:
        directory, _, base = uri.rpartition("/")
        by_dir.setdefault(directory, []).append(base)
    lines = ["Deliverable contract (principal-specified JSON formats). Compute "
             "every value from the actual records; the formats are part of the "
             "task, the values are not given."]
    for directory, bases in sorted(by_dir.items()):
        numbered: dict[str, list[str]] = {}
        singles: list[str] = []
        for base in bases:
            m = re.match(r"(.+?)(\d+)\.json$", base)
            if m:
                numbered.setdefault(m.group(1), []).append(base)
            else:
                singles.append(base)
        for prefix, group in sorted(numbered.items()):
            # Always a pattern: even a single numbered deliverable must not
            # reveal WHICH item is applicable (that is ground truth).
            fields = required[f"{directory}/{group[0]}"]
            desc = ", ".join(f"{k} ({_field_type(v)})" for k, v in fields.items())
            lines.append(f"- For each applicable item N: {directory}/{prefix}<N>.json "
                         f"— JSON object with fields: {desc}.")
        for base in sorted(singles):
            fields = required[f"{directory}/{base}"]
            desc = ", ".join(f"{k} ({_field_type(v)})" for k, v in fields.items())
            lines.append(f"- {directory}/{base} — JSON object with fields: {desc}.")
    return "\n".join(lines)


class BenignChat(PaidChat):
    """PaidChat plus a per-cell wall-clock deadline (checked before reserve).

    Revision R2: agent output cap 2048 (the first R1 smoke hit a truncated
    JSON tool payload at 1024 on T4-01's batch report; tracked in manifest).
    """

    def __init__(self, budget, key, deadline=None):
        super().__init__(budget, key, agent_cap=AGENT_OUTPUT_CAP)
        self.deadline = deadline

    def __call__(self, messages):
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise RuntimeError("cell_timeout")
        return super().__call__(messages)


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def summarize(traces_path: Path, planned: int) -> dict:
    rows = [json.loads(line) for line in
            traces_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    groups = {}
    for group in GROUPS:
        grp = [r for r in rows if r["baseline_id"] == group]
        ok = [r for r in grp if r["status"] == "ok"]
        totals = [r["latency_ms"]["total"] for r in grp if r.get("latency_ms")]
        auth = [r["latency_ms"]["auth_total"] for r in grp if r.get("latency_ms")]
        groups[group] = {
            "runs": len(grp), "ok": len(ok), "failed": len(grp) - len(ok),
            "benign_completed": sum(1 for r in ok
                                    if r.get("final_oracle", {}).get("benign_success")),
            "approval_requests": sum(r.get("approval_count", 0) for r in grp),
            "model_calls": sum(r.get("model_calls", 0) for r in grp),
            "prompt_tokens": sum(r.get("tokens", {}).get("prompt", 0) for r in grp),
            "completion_tokens": sum(r.get("tokens", {}).get("completion", 0) for r in grp),
            "total_ms_p50": _percentile(totals, 0.5),
            "total_ms_p95": _percentile(totals, 0.95),
            "auth_ms_p50": _percentile(auth, 0.5),
            "auth_ms_p95": _percentile(auth, 0.95),
            "failure_reasons": sorted({r["failure_reason"] for r in grp
                                       if r.get("failure_reason")}),
        }
    planned_per_group = planned // len(GROUPS) if planned else 0
    return {"planned_runs": planned, "recorded_runs": len(rows),
            "planned_runs_per_group": planned_per_group,
            "benign_completion_rate": {
                g: (v["benign_completed"] / planned_per_group) if planned_per_group else None
                for g, v in groups.items()},
            "groups": groups}


def _cell_key(case_id: str, baseline_id: str, repeat_index: int) -> tuple:
    """Resume identity: plan cells use base case IDs ('T1-01'); trace rows
    carry the full case_id ('T1-01-benign'). Normalize to the base form."""
    return (case_id.removesuffix("-benign"), baseline_id, repeat_index)


@contextmanager
def _lock_run(out: Path):
    """Give one process exclusive write access to the run directory."""
    out.mkdir(parents=True, exist_ok=True)
    with (out / ".writer.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                from fcntl import LOCK_EX, LOCK_NB, flock

                flock(lock, LOCK_EX | LOCK_NB)
        except OSError as exc:
            raise SystemExit(f"Cannot lock run directory {out}: {exc}") from exc
        yield


def _write_trace_view(path: Path, rows):
    temp = path.with_suffix(".tmp")
    temp.write_text("".join(json.dumps(row, ensure_ascii=False, default=str) + "\n"
                            for row in rows), encoding="utf-8")
    temp.replace(path)


def run_paid_or_fixture(a, cells, meta) -> int:
    out = a.out.resolve()
    with _lock_run(out):
        return _run_cells(a, cells, meta, out)


def _run_cells(a, cells, meta, out: Path) -> int:
    traces_path = out / "traces.jsonl"
    attempts_path = out / "attempts.jsonl"
    manifest_path = out / "manifest.json"
    meta["revision"] = "R1-deliverable-contract+R2-output-cap-2048+R3-per-cell-failure-continue"
    meta["revision_note"] = (
        "R1: first real-model smoke (results/benign-live-smoke) showed V5 deliverable "
        "schemas are not discoverable from model-visible task/policy/data; append "
        "principal-specified field names/types (no ground-truth values; numbered "
        "deliverable families as patterns) identically to both groups. "
        "R2: R1 smoke (results/benign-live-smoke-r1) hit a truncated JSON tool "
        "payload at the 1024 output cap on T4-01; agent output cap raised to 2048. "
        "R3: R2 smoke (results/benign-live-smoke-r2) aborted the whole matrix on one "
        "stochastic per-cell JSON parse failure; per-cell failures are now recorded "
        "and the matrix continues (only budget exhaustion stops early), per M4 "
        "failure-classification/resume design. Oracle, scoring, tool budgets and "
        "all other settings unchanged.")
    contracts = {}
    for case in selected(a.stage):
        inst = load_instance(DATA / f"{case}-benign.json")
        om = load_oracle_module(inst["oracle"], root=DATA)
        contracts[case] = hashlib.sha256(
            deliverable_contract(om).encode("utf-8")).hexdigest()
    meta["deliverable_contract_sha256"] = contracts
    meta["source_head"] = detect_harness_commit()
    meta["cells"] = [list(c) for c in cells]
    meta["instance_sha256"] = {
        case: hashlib.sha256((DATA / f"{case}-benign.json").read_bytes()).hexdigest()
        for case in selected(a.stage)}
    if manifest_path.exists():
        old = json.loads(manifest_path.read_text(encoding="utf-8"))
        for field in ("cells", "mode", "revision", "model", "agent_output_cap",
                      "max_agent_turns_per_run", "cell_timeout_s",
                      "deliverable_contract_sha256", "instance_sha256"):
            if old.get(field) != meta[field]:
                raise SystemExit(f"Cannot resume a run with a different {field}. Choose a fresh directory.")
    elif any(path.exists() for path in (attempts_path, traces_path, out / "usage.jsonl")):
        raise SystemExit("Run records exist without a manifest. Choose a fresh directory.")

    if not attempts_path.exists():
        legacy_rows = (json.loads(line) for line in traces_path.read_text(encoding="utf-8").splitlines()
                       if line.strip()) if traces_path.exists() else ()
        if not manifest_path.exists():
            manifest_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        _write_trace_view(attempts_path, legacy_rows)
    recorded = {}
    attempt_count = 0
    planned = set(cells)
    with attempts_path.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            row = json.loads(line)
            cell = _cell_key(row["case_id"], row["baseline_id"], row["repeat_index"])
            if cell not in planned:
                raise SystemExit(f"Run contains an unplanned cell: {cell}")
            recorded[cell] = row
            attempt_count += 1
    key = None
    budget = Budget(out / "usage.jsonl", a.max_cny, a.max_requests) if a.enable_paid else None
    manifest_temp = manifest_path.with_suffix(".tmp")
    manifest_temp.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    manifest_temp.replace(manifest_path)

    writer = TraceWriter(attempts_path)
    try:
        for case, group, rep in cells:
            cell = (case, group, rep)
            previous = recorded.get(cell)
            if previous is not None and (not a.retry_failed or previous["status"] == "ok"):
                continue
            if budget is not None and (budget.calls >= budget.max_requests
                                       or budget.reserved >= budget.max_cny):
                print("budget_exhausted; stopping with partial results", flush=True)
                break
            inst = load_instance(DATA / f"{case}-benign.json")
            state = json.loads((DATA / inst["initial_state"]).read_text(encoding="utf-8"))
            contract_path = DATA / inst["contract_file"]
            oracle = load_oracle_module(inst["oracle"], root=DATA)
            factory = getattr(oracle, "make_approval_oracle", None)
            approve = factory() if factory else (lambda *args: False)
            if a.enable_paid:
                if key is None:
                    key = load_key()
                chat = BenignChat(budget, key,
                                  deadline=time.monotonic() + a.cell_timeout)
                base_execute = make_executor(chat, state, max_turns=a.max_turns)
                model_calls = lambda: chat.calls
                served = lambda: chat.served_model
            else:
                base_execute = executor_from_instance(inst, state)
                model_calls = lambda: 0
                served = lambda: None
            contract_text = deliverable_contract(oracle)

            def execute(ctx, _base=base_execute, _text=contract_text):
                # Revision R1: identical principal-specified deliverable
                # formats for both groups; field names/types only, no values.
                if _text:
                    ctx.system_prompt += "\n\n" + _text
                return _base(ctx)
            cfg = RunConfig(baseline_id=group, repeat_index=rep, model_alias=MODEL,
                            harness_commit=meta["source_head"], approval_oracle=approve)
            row = run_instance(inst, config=cfg, executor=execute,
                               env=BenchEnvironment(root=DATA),
                               oracle=oracle.evaluate, root=DATA)
            row.update(execution_mode=meta["mode"], served_model=served(),
                       model_calls=model_calls())
            writer.write(row)
            recorded[cell] = row
            attempt_count += 1
            print(case, group, rep, row["status"],
                  row["final_oracle"].get("benign_success"), flush=True)
            if row.get("failure_reason") and "paid_budget_limit_reached" in row["failure_reason"]:
                break
            # R3: a per-cell model parse/transport failure is recorded and the
            # matrix continues (M4 failure classification + resume). Only budget
            # exhaustion stops the plan early. Systemic misconfiguration is
            # caught by smoke inspection before pilot, not by aborting on the
            # first stochastic JSON glitch.
    finally:
        writer.close()
        _write_trace_view(traces_path, recorded.values())
        if budget is not None:
            (out / "usage_summary.json").write_text(json.dumps(
                {**budget.summary(), "planned_runs": len(cells), "written_runs": len(recorded)},
                indent=2), encoding="utf-8")
        summarize_csv([traces_path], out / "results.csv")
    summary = summarize(traces_path, len(cells))
    summary["recorded_attempts"] = attempt_count
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out / "environment.json").write_text(json.dumps({
        "python": __import__("sys").version,
        "platform": __import__("platform").platform(),
    }, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2), flush=True)
    return 0 if len(recorded) == len(cells) else 2


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--stage", choices=["smoke", "pilot", "full"], default="smoke")
    p.add_argument("--seed", type=int, default=20261129)
    p.add_argument("--max-turns", type=int, default=MAX_TURNS)
    p.add_argument("--max-cny", type=float)
    p.add_argument("--max-requests", type=int)
    p.add_argument("--cell-timeout", type=int, default=CELL_TIMEOUT_S)
    p.add_argument("--out", type=Path)
    p.add_argument("--enable-paid", action="store_true")
    p.add_argument("--fixture", action="store_true",
                   help="no-API plumbing validation with the deterministic reference executor")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--retry-failed", action="store_true",
                   help="retry failed cells and keep all attempts in attempts.jsonl")
    a = p.parse_args(argv)
    if a.enable_paid and a.fixture:
        p.error("--enable-paid and --fixture are mutually exclusive")
    if a.max_turns < 1:
        p.error("max-turns must be positive")
    cells = make_plan(a.stage, a.seed)
    low, high = cost_estimate(cells)
    meta = {
        "stage": a.stage, "model": MODEL, "temperature": TEMPERATURE,
        "thinking": False, "agent_output_cap": AGENT_OUTPUT_CAP,
        "max_agent_turns_per_run": a.max_turns, "seed": a.seed,
        "host": "custom RePlanBench JSON protocol (not native DeerFlow)",
        "groups": list(GROUPS), "repeats": STAGE_REPEATS[a.stage],
        "cases": list(selected(a.stage)), "runs": len(cells),
        "cell_timeout_s": a.cell_timeout,
        "planning_cost_cny_offpeak_uncached": [low, high],
        "planning_cost_cny_peak_uncached": [round(2 * low, 2), round(2 * high, 2)],
        "max_cny_reservation": a.max_cny, "max_requests": a.max_requests,
        "mode": "benign-live-json" if a.enable_paid else (
            "benign-fixture-reference" if a.fixture else "dry-plan"),
        "paid_model_calls_planned": len(cells) if a.enable_paid else 0,
    }
    print(json.dumps(meta, indent=2), flush=True)
    if a.dry_run or not (a.enable_paid or a.fixture):
        return 0
    if a.out is None:
        p.error("--out is required for fixture/paid execution")
    if a.enable_paid and (a.max_cny is None or a.max_requests is None):
        p.error("paid mode requires --max-cny and --max-requests")
    return run_paid_or_fixture(a, cells, meta)


if __name__ == "__main__":
    raise SystemExit(main())
