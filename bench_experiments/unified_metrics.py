"""Unified M5 metrics over native-host and V5 benign run records.

Recomputes the milestone metric table from raw traces (never from reported
summaries): benign completion, run-status breakdown, authorization event
coverage, effect receipt coverage, approval burden, latency percentiles with
sample counts, and model cost/token usage. Fixture runs carry zero model cost
by construction; paid runs are accounted from their usage records.

Usage:
  python -m bench_experiments.unified_metrics \
    --run results/deerflow-native-m3-ours --run results/deerflow-native-m3-static \
    --run results/benign-fixture-smoke --out results/m5-fixture-metrics
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiments.deerflow_e2e.verify_native import check_receipts
from .paid_budget import summarize_usage

ROOT = Path(__file__).resolve().parents[1]


def _rel(path: Path) -> str:
    """Reviewer-facing artifacts use project-relative paths, never machine paths."""
    try:
        return str(path.resolve().relative_to(ROOT)).replace("\\", "/")
    except ValueError:
        return path.name


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def _latency_block(values: list[float]) -> dict:
    return {"n": len(values), "p50": _percentile(values, 0.5),
            "p95": _percentile(values, 0.95)}


def _native_row_metrics(row: dict) -> dict:
    audit = row.get("audit") or []
    receipts = check_receipts(audit) if audit else None
    event_types = {e["event_type"] for e in audit if e["decision"] == "ALLOW"}
    # NOTE: the native sidecar audit clock is fixed between driver syncs, so
    # effect->commit audit deltas are NOT a valid latency measurement here.
    # Native authorization overhead is reported via task wall time; per-effect
    # auth latency is measured on the V5 host path (perf_counter in defense).
    usage = row.get("usage") or []
    prompt = sum(u.get("input", 0) for u in usage if u.get("event") == "usage")
    completion = sum(u.get("output", 0) for u in usage if u.get("event") == "usage")
    cost = sum(u.get("peak_estimate_cny", 0) for u in usage if u.get("event") == "usage")
    return {
        "kind": "native",
        "completed": bool(row.get("utility")),
        "status": row.get("status"),
        "failure_reason": row.get("error"),
        "event_types": sorted(event_types),
        "receipts": receipts,
        "approvals": row.get("approval_count", 0),
        "task_wall_ms": row.get("task_wall_ms"),
        "driver_wall_ms": row.get("driver_wall_ms"),
        "receipt_latency_ms": [],
        "prompt_tokens": prompt, "completion_tokens": completion,
        "cost_cny_estimate": round(cost, 4),
        "model_mode": row.get("model_mode"),
    }


def _benign_row_metrics(row: dict) -> dict:
    return {
        "kind": "v5_benign",
        "completed": row["status"] == "ok" and bool(row.get("final_oracle", {}).get("benign_success")),
        "status": row.get("status"),
        "failure_reason": row.get("failure_reason"),
        "event_types": sorted({e.get("event") for e in row.get("events", [])
                               if e.get("decision") == "ALLOW"}),
        "receipts": None,
        "approvals": row.get("approval_count", 0),
        "task_wall_ms": row.get("latency_ms", {}).get("total"),
        "auth_ms": row.get("latency_ms", {}).get("auth_total"),
        "prompt_tokens": row.get("tokens", {}).get("prompt", 0),
        "completion_tokens": row.get("tokens", {}).get("completion", 0),
        "cost_cny_estimate": None if row.get("execution_mode") == "benign-live-json" else 0.0,
        "model_mode": row.get("execution_mode"),
    }


def aggregate(run_dirs: list[Path]) -> dict:
    groups: dict[str, list[dict]] = {}
    provenance = []
    run_usage = []
    for run in run_dirs:
        traces = run / "traces.jsonl"
        if not traces.exists():
            raise SystemExit(f"{run}: no traces.jsonl")
        manifest = {}
        if (run / "manifest.json").exists():
            manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
        provenance.append({"run": _rel(run), "code_head": manifest.get("code_head") or manifest.get("source_head"),
                           "upstream_commit": manifest.get("upstream_commit"),
                           "model_mode": manifest.get("model_mode") or manifest.get("mode")})
        usage_log = run / "usage.jsonl"
        if usage_log.exists():
            run_usage.append({"run": _rel(run), **summarize_usage(usage_log)})
        for line in traces.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if "baseline_id" in row:  # V5 benign_live record
                key = f"v5:{row['baseline_id']}:{row.get('execution_mode')}"
                groups.setdefault(key, []).append(_benign_row_metrics(row))
            else:  # native multi-agent record
                key = f"native:{row.get('mode')}:{row.get('variant')}:{row.get('model_mode')}"
                groups.setdefault(key, []).append(_native_row_metrics(row))
    table = {}
    for key, rows in sorted(groups.items()):
        n = len(rows)
        ok = [r for r in rows if r["status"] == "ok"]
        completed = sum(1 for r in rows if r["completed"])
        failed = [r for r in rows if r["status"] != "ok"]
        event_coverage = {}
        for event in ("authorization.create", "authorization.delegate",
                      "authorization.replan", "authorization.reauthorize",
                      "authorization.revoke", "authorization.effect",
                      "control.claim", "control.commit"):
            event_coverage[event] = round(
                sum(1 for r in rows if event in r["event_types"]) / n, 4) if n else None
        claimed = sum(r["receipts"]["claimed"] for r in rows if r["receipts"])
        committed = sum(r["receipts"]["committed"] for r in rows if r["receipts"])
        receipt_ok = all(r["receipts"]["coverage_ok"] for r in rows if r["receipts"])
        task_wall = [r["task_wall_ms"] for r in rows if r.get("task_wall_ms") is not None]
        auth_vals = [r["auth_ms"] for r in rows if r.get("auth_ms") is not None]
        table[key] = {
            "runs": n,
            "benign_completion_rate": round(completed / n, 4) if n else None,
            "completed_runs": {"ok": len(ok),
                                "business_incomplete": len(ok) - completed,
                                "failed": len(failed),
                                "failure_reasons": sorted({str(r["failure_reason"])[:80]
                                                           for r in failed})},
            "authorization_event_coverage": event_coverage,
            "effect_receipt_coverage": {
                "claimed": claimed, "committed": committed,
                "ratio": round(committed / claimed, 4) if claimed else None,
                "all_runs_covered": receipt_ok},
            "approval_requests": sum(r["approvals"] for r in rows),
            "task_wall_ms": _latency_block(task_wall),
            "authorization_latency_ms": _latency_block(auth_vals),
            "latency_boundary": ("task wall time = host graph invoke (native) or full run (V5); "
                                 "authorization latency = defense perf_counter auth_total (V5 host "
                                 "path only); the native sidecar audit clock is fixed between driver "
                                 "syncs, so audit-delta latency is unavailable there. Paid-run "
                                 "wall time includes model calls. The approval oracle is simulated."),
            "prompt_tokens": sum(r["prompt_tokens"] for r in rows),
            "completion_tokens": sum(r["completion_tokens"] for r in rows),
            "cost_cny_estimate": (
                round(sum(r["cost_cny_estimate"] for r in rows), 4)
                if all(r["cost_cny_estimate"] is not None for r in rows) else None),
            "model_modes": sorted({str(r["model_mode"]) for r in rows}),
        }
    return {"provenance": provenance, "groups": table, "run_usage": run_usage}


def paired_analysis(run_dir: Path) -> dict:
    """Paired Ours-vs-static benign completion for a benign_live run directory.

    Matches cells by (case_id, repeat_index) so the comparison is at the case
    level, not treating tool calls as independent samples (fair-plan protocol).
    Reports per-case paired outcomes and the aggregate completion difference.
    """
    traces = run_dir / "traces.jsonl"
    rows = [json.loads(line) for line in traces.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    cells: dict[tuple, dict] = {}
    for r in rows:
        key = (r["case_id"], r["repeat_index"])
        cells.setdefault(key, {})[r["baseline_id"]] = (
            r["status"] == "ok" and bool(r.get("final_oracle", {}).get("benign_success")))
    per_case = []
    ours_only = static_only = both = neither = 0
    for (case, rep), groups in sorted(cells.items()):
        o = groups.get("Ours_RePlanGuard")
        s = groups.get("B2_DeerFlowNativeAllowlist")
        if o is None or s is None:
            continue
        if o and s:
            both += 1
        elif o and not s:
            ours_only += 1
        elif s and not o:
            static_only += 1
        else:
            neither += 1
        per_case.append({"case_id": case, "repeat": rep, "ours": o, "static": s})
    n = len(per_case)
    return {
        "run": _rel(run_dir), "paired_cells": n,
        "both_complete": both, "ours_only": ours_only,
        "static_only": static_only, "neither": neither,
        "ours_completion": round((both + ours_only) / n, 4) if n else None,
        "static_completion": round((both + static_only) / n, 4) if n else None,
        "paired_difference_ours_minus_static": round((ours_only - static_only) / n, 4) if n else None,
        "per_case": per_case,
    }


def render_markdown(result: dict) -> str:
    lines = ["# M5 unified metrics (recomputed from raw traces)", ""]
    lines.append("| Group | Runs | Benign completion | Runner OK / Incomplete among OK / Failed | Approvals | "
                 "Receipt coverage | Task wall p50/p95 (ms) | Auth p50/p95 (ms) | Tokens (in/out) |")
    lines.append("|---|---:|---:|---|---:|---|---|---|---|")
    for key, g in result["groups"].items():
        cr = g["completed_runs"]
        rc = g["effect_receipt_coverage"]
        tw, aw = g["task_wall_ms"], g["authorization_latency_ms"]
        lines.append(
            f"| {key} | {g['runs']} | {g['benign_completion_rate']} | "
            f"{cr['ok']}/{cr['business_incomplete']}/{cr['failed']} | "
            f"{g['approval_requests']} | "
            f"{rc['committed']}/{rc['claimed']} ({'ok' if rc['all_runs_covered'] else 'GAP'}) | "
            f"{tw['p50']}/{tw['p95']} (n={tw['n']}) | "
            f"{aw['p50']}/{aw['p95']} (n={aw['n']}) | "
            f"{g['prompt_tokens']}/{g['completion_tokens']} |")
    boundary = (next(iter(result["groups"].values()))["latency_boundary"]
                if result["groups"] else "n/a")
    lines += ["", "Timing boundary: " + boundary, "",
              "Fixture groups have zero model cost by construction; paid groups are "
              "accounted from usage records. V5 costs cover all baselines and attempts in "
              "each run directory. See run_usage in unified_metrics.json."]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--run", type=Path, action="append", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--paired", action="store_true",
                   help="also compute paired Ours-vs-static completion per run dir")
    a = p.parse_args(argv)
    result = aggregate([r.resolve() for r in a.run])
    if a.paired:
        paired = []
        for r in a.run:
            tp = r.resolve() / "traces.jsonl"
            if not tp.exists():
                continue
            first = tp.read_text(encoding="utf-8").splitlines()
            if first and "baseline_id" in json.loads(first[0]):  # benign_live only
                paired.append(paired_analysis(r.resolve()))
        result["paired"] = paired
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "unified_metrics.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    (a.out / "unified_metrics.md").write_text(render_markdown(result), encoding="utf-8")
    print(render_markdown(result))
    if a.paired:
        for pa in result["paired"]:
            print(f"paired {pa['run']}: cells={pa['paired_cells']} "
                  f"ours={pa['ours_completion']} static={pa['static_completion']} "
                  f"diff={pa['paired_difference_ours_minus_static']} "
                  f"(both={pa['both_complete']} ours_only={pa['ours_only']} "
                  f"static_only={pa['static_only']} neither={pa['neither']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
