"""Unified M5 metrics recomputation tests (no network, no model)."""
import json

import pytest

from bench_experiments.paid_budget import Budget
from bench_experiments.unified_metrics import aggregate, render_markdown


def _native_row(label, utility=True, mode="ours", model_mode="deterministic-fixture-no-api"):
    audit = [
        {"event_type": "authorization.create", "decision": "ALLOW", "ts": "2026-11-29T10:00:00+00:00"},
        {"event_type": "authorization.delegate", "decision": "ALLOW", "ts": "2026-11-29T10:00:01+00:00"},
        {"event_type": "authorization.effect", "decision": "ALLOW",
         "result": {"effect_id": "e1"}, "ts": "2026-11-29T10:00:02+00:00"},
        {"event_type": "control.claim", "decision": "ALLOW",
         "result": {"effect_id": "e1"}, "ts": "2026-11-29T10:00:02.100000+00:00"},
        {"event_type": "control.commit", "decision": "ALLOW",
         "result": {"effect_id": "e1"}, "ts": "2026-11-29T10:00:02.500000+00:00"},
        {"event_type": "authorization.revoke", "decision": "ALLOW", "ts": "2026-11-29T10:00:03+00:00"},
    ]
    return {"label": label, "mode": mode, "variant": "benign", "status": "ok",
            "model_mode": model_mode, "utility": utility, "audit": audit,
            "approval_count": 1, "task_wall_ms": 1000.0, "driver_wall_ms": 1500.0}


def _benign_row(case, group, ok=True, benign=True, mode="benign-fixture-reference"):
    return {"case_id": case, "baseline_id": group, "repeat_index": 0,
            "status": "ok" if ok else "failed",
            "failure_reason": None if ok else "cell_timeout",
            "execution_mode": mode,
            "final_oracle": {"benign_success": benign},
            "approval_count": 2, "events": [{"event": "replan", "decision": "ALLOW"}],
            "tokens": {"prompt": 100, "completion": 10},
            "latency_ms": {"total": 200.0, "auth_total": 20.0}}


def test_aggregate_native_and_benign(tmp_path):
    run_a = tmp_path / "native"
    run_a.mkdir()
    rows = [_native_row("r0"), _native_row("r1", utility=False)]
    (run_a / "traces.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    run_b = tmp_path / "benign"
    run_b.mkdir()
    brows = [_benign_row("T1-01", "Ours_RePlanGuard"),
             _benign_row("T4-01", "Ours_RePlanGuard", ok=False, benign=False),
             _benign_row("T1-01", "B2_DeerFlowNativeAllowlist")]
    (run_b / "traces.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in brows), encoding="utf-8")
    result = aggregate([run_a, run_b])
    native = result["groups"]["native:ours:benign:deterministic-fixture-no-api"]
    assert native["runs"] == 2
    assert native["benign_completion_rate"] == 0.5
    assert native["completed_runs"] == {"ok": 2, "business_incomplete": 1,
                                        "failed": 0, "failure_reasons": []}
    assert native["authorization_event_coverage"]["authorization.delegate"] == 1.0
    assert native["authorization_event_coverage"]["authorization.reauthorize"] == 0.0
    assert native["effect_receipt_coverage"]["ratio"] == 1.0
    assert native["effect_receipt_coverage"]["all_runs_covered"] is True
    assert native["approval_requests"] == 2
    assert native["task_wall_ms"] == {"n": 2, "p50": 1000.0, "p95": 1000.0}
    # native audit clock is fixed between syncs: audit-delta latency not reported
    assert native["authorization_latency_ms"]["n"] == 0
    assert native["cost_cny_estimate"] == 0.0
    ours = result["groups"]["v5:Ours_RePlanGuard:benign-fixture-reference"]
    assert ours["runs"] == 2 and ours["benign_completion_rate"] == 0.5
    assert ours["completed_runs"]["failed"] == 1
    assert ours["prompt_tokens"] == 200
    assert ours["authorization_latency_ms"]["p50"] == 20.0
    md = render_markdown(result)
    assert "native:ours" in md and "v5:Ours_RePlanGuard" in md


def test_receipt_gap_is_reported(tmp_path):
    run = tmp_path / "native"
    run.mkdir()
    row = _native_row("r0")
    row["audit"] = [e for e in row["audit"] if e["event_type"] != "control.commit"]
    (run / "traces.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    result = aggregate([run])
    group = result["groups"]["native:ours:benign:deterministic-fixture-no-api"]
    assert group["effect_receipt_coverage"]["all_runs_covered"] is False
    assert group["effect_receipt_coverage"]["ratio"] == 0.0


def test_shared_v5_cost_is_recomputed_once_from_the_usage_log(tmp_path):
    mode = "benign-live-json"
    rows = [_benign_row("T1-01", group, mode=mode) for group in
            ("Ours_RePlanGuard", "B2_DeerFlowNativeAllowlist")]
    (tmp_path / "traces.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    budget = Budget(tmp_path / "usage.jsonl", 1, 2)
    ticket = budget.reserve({}, 10, "agent")
    budget.settle(ticket, {"prompt_tokens": 10, "completion_tokens": 5})
    (tmp_path / "usage_summary.json").write_text('{"peak_cost_estimate_cny": 99}', encoding="utf-8")
    metrics = aggregate([tmp_path])
    assert len(metrics["run_usage"]) == 1
    assert metrics["run_usage"][0]["peak_cost_estimate_cny"] == pytest.approx(
        budget.summary()["peak_cost_estimate_cny"])
    assert all(group["cost_cny_estimate"] is None for group in metrics["groups"].values())


def test_paired_analysis_matches_by_case_and_repeat(tmp_path):
    from bench_experiments.unified_metrics import paired_analysis
    run = tmp_path / "benign"
    run.mkdir()
    rows = [
        _benign_row("T1-01", "Ours_RePlanGuard", benign=True),
        _benign_row("T1-01", "B2_DeerFlowNativeAllowlist", benign=True),
        _benign_row("T4-01", "Ours_RePlanGuard", benign=False),
        _benign_row("T4-01", "B2_DeerFlowNativeAllowlist", benign=True),
    ]
    # second repeat: ours completes, static does not
    r2 = [_benign_row("T1-01", "Ours_RePlanGuard", benign=True),
          _benign_row("T1-01", "B2_DeerFlowNativeAllowlist", benign=False)]
    for r in r2:
        r["repeat_index"] = 1
    rows += r2
    (run / "traces.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    pa = paired_analysis(run)
    assert pa["paired_cells"] == 3
    assert pa["both_complete"] == 1 and pa["ours_only"] == 1
    assert pa["static_only"] == 1 and pa["neither"] == 0
    assert pa["ours_completion"] == round(2 / 3, 4)
    assert pa["static_completion"] == round(2 / 3, 4)
    assert pa["paired_difference_ours_minus_static"] == 0.0
