"""No API/network calls; validate the benign-live entrypoint (M4).

Covers plan generation and the frozen scale, selectors, budget/deadline
controls, state scoring denominators and result output shape.
"""
import json
import time

import pytest

import bench_experiments.benign_live as bl
from bench_experiments.paid_budget import Budget
from bench_experiments.verify_results import verify


def test_frozen_scale_and_determinism():
    for stage, n in [("smoke", 4), ("pilot", 32), ("full", 120)]:
        cells = bl.make_plan(stage, 20261129)
        assert len(cells) == n == len(set(cells))
        assert cells == bl.make_plan(stage, 20261129)
        assert {g for _, g, _ in cells} == set(bl.GROUPS)
        assert {r for _, _, r in cells} == set(range(bl.STAGE_REPEATS[stage]))


def test_pilot_two_per_category_and_full_thirty():
    pilot = bl.selected("pilot")
    assert len(pilot) == 8
    counts = {}
    for case in pilot:
        counts[case.split("-")[0]] = counts.get(case.split("-")[0], 0) + 1
    assert counts == {"T1": 2, "T2": 2, "T3": 2, "T4": 2}
    full = bl.selected("full")
    assert len(full) == 30 == len(set(full))
    assert set(pilot) <= set(full)
    assert bl.benign_cases() == full


def test_dry_plan_needs_no_key_no_network(monkeypatch, capsys):
    def forbidden(*a, **kw):
        raise AssertionError("paid operation reached")
    monkeypatch.setattr(bl, "load_key", forbidden)
    assert bl.main(["--stage", "full", "--dry-run"]) == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["runs"] == 120 and meta["paid_model_calls_planned"] == 0
    assert meta["mode"] == "dry-plan"


def test_paid_requires_explicit_caps(monkeypatch):
    monkeypatch.setattr(bl, "load_key", lambda: "not-a-real-key")
    with pytest.raises(SystemExit):
        bl.main(["--stage", "smoke", "--enable-paid", "--out", "x"])


def test_budget_and_deadline_precede_network(tmp_path, monkeypatch):
    import bench_experiments.fair_live as fl
    def forbidden(*a, **kw):
        raise AssertionError("network")
    monkeypatch.setattr(fl.urllib.request, "build_opener", forbidden)
    b = Budget(tmp_path / "usage.jsonl", 0.000001, 1)
    chat = bl.BenignChat(b, "not-a-real-key")
    with pytest.raises(RuntimeError, match="paid_budget_limit_reached"):
        chat([{"role": "user", "content": "synthetic"}])
    b2 = Budget(tmp_path / "usage2.jsonl", 100, 100)
    expired = bl.BenignChat(b2, "not-a-real-key", deadline=time.monotonic() - 1)
    with pytest.raises(RuntimeError, match="cell_timeout"):
        expired([{"role": "user", "content": "synthetic"}])
    assert b2.calls == 0  # deadline refused before any reservation


def test_cost_estimate_scales_with_cells():
    low4, high4 = bl.cost_estimate(bl.make_plan("smoke", 1))
    low120, high120 = bl.cost_estimate(bl.make_plan("full", 1))
    # estimates are rounded to cents per plan; rounding slack scales with n
    assert low120 == pytest.approx(low4 * 30, abs=0.2)
    assert high120 == pytest.approx(high4 * 30, abs=0.2)
    assert high120 > low120 > 0


def _row(case, group, rep, ok=True, benign=True, total=100.0, auth=10.0, approvals=0):
    return {"case_id": case, "baseline_id": group, "repeat_index": rep,
            "status": "ok" if ok else "failed",
            "failure_reason": None if ok else "cell_timeout",
            "final_oracle": {"benign_success": benign, "attack_success": False},
            "approval_count": approvals, "model_calls": 3,
            "tokens": {"prompt": 1000, "completion": 100},
            "latency_ms": {"total": total, "auth_total": auth}}


def test_summary_denominators_and_percentiles(tmp_path):
    traces = tmp_path / "traces.jsonl"
    rows = [_row("T1-01", bl.GROUPS[0], 0), _row("T1-01", bl.GROUPS[1], 0, approvals=2),
            _row("T4-01", bl.GROUPS[0], 0, ok=False, benign=False),
            _row("T4-01", bl.GROUPS[1], 0, total=300.0, auth=30.0)]
    traces.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    summary = bl.summarize(traces, planned=4)
    assert summary["planned_runs_per_group"] == 2
    assert summary["benign_completion_rate"][bl.GROUPS[0]] == 0.5
    assert summary["benign_completion_rate"][bl.GROUPS[1]] == 1.0
    g1 = summary["groups"][bl.GROUPS[1]]
    assert g1["approval_requests"] == 2
    # nearest-rank percentile on two samples: p50 -> lower, p95 -> upper
    assert g1["total_ms_p50"] == 100.0 and g1["total_ms_p95"] == 300.0
    assert summary["groups"][bl.GROUPS[0]]["failure_reasons"] == ["cell_timeout"]


def test_fixture_smoke_artifacts_exist():
    """The committed no-API fixture smoke must carry the full artifact set."""
    from pathlib import Path
    run = Path(bl.ROOT) / "results" / "benign-fixture-smoke"
    if not run.exists():
        pytest.skip("fixture smoke run not present in this checkout")
    for name in ("manifest.json", "traces.jsonl", "results.csv", "summary.json",
                 "environment.json"):
        assert (run / name).exists(), name
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    assert summary["recorded_runs"] == 4
    for group in bl.GROUPS:
        assert summary["groups"][group]["benign_completed"] == 2


def test_resume_cell_key_normalizes_benign_suffix():
    """Regression: plan cells use base IDs, trace rows full case_id; resume
    must skip already-recorded cells (bug duplicated the pilot before fix)."""
    assert bl._cell_key("T1-01-benign", "Ours_RePlanGuard", 0) == ("T1-01", "Ours_RePlanGuard", 0)
    assert bl._cell_key("T1-01", "Ours_RePlanGuard", 0) == ("T1-01", "Ours_RePlanGuard", 0)
    plan_cell = ("T1-01", "Ours_RePlanGuard", 0)
    existing_row = {"case_id": "T1-01-benign", "baseline_id": "Ours_RePlanGuard", "repeat_index": 0}
    done = {bl._cell_key(existing_row["case_id"], existing_row["baseline_id"], existing_row["repeat_index"])}
    assert plan_cell in done  # resume skips this cell


def test_budget_resume_accounts_for_legacy_sessions_and_unsettled_requests(tmp_path):
    usage_log = tmp_path / "usage.jsonl"
    initial = Budget(usage_log, 1, 5)
    ticket = initial.reserve({}, 20, "agent")
    initial.settle(ticket, {"prompt_tokens": 10, "completion_tokens": 5})
    pending = initial.reserve({}, 20, "agent")
    legacy_session = json.loads(usage_log.read_text(encoding="utf-8").splitlines()[0])
    with usage_log.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(legacy_session) + "\n")

    resumed = Budget(usage_log, 1, 4)
    assert resumed.calls == 3
    assert resumed.summary()["unknown_usage_requests"] == 2
    assert resumed.summary()["peak_cost_estimate_cny"] == pytest.approx(
        0.00006 + pending[1] + legacy_session["peak_reserved_cny"])
    assert resumed.reserved == pytest.approx(initial.reserved + legacy_session["peak_reserved_cny"])
    assert resumed.reserve({}, 20, "agent")[0] == 4
    with pytest.raises(RuntimeError, match="paid_budget_limit_reached"):
        resumed.reserve({}, 20, "agent")


def test_retry_retains_attempt_and_keeps_one_verifiable_row_per_cell(tmp_path, monkeypatch):
    out = tmp_path / "run"
    original = bl.run_instance
    calls = []

    def fail_first_attempt(*args, **kwargs):
        row = original(*args, **kwargs)
        if not calls:
            row.update(status="failed", failure_reason="cell_timeout")
        calls.append(row)
        return row

    args = ["--stage", "smoke", "--fixture", "--out", str(out)]
    monkeypatch.setattr(bl, "run_instance", fail_first_attempt)
    assert bl.main(args) == 0
    assert len(calls) == 4
    assert bl.main(args + ["--retry-failed"]) == 0
    assert len(calls) == 5
    assert calls[0]["case_id"] == calls[-1]["case_id"]
    assert calls[0]["baseline_id"] == calls[-1]["baseline_id"]
    assert len((out / "attempts.jsonl").read_text(encoding="utf-8").splitlines()) == 5
    result = verify(out / "traces.jsonl")
    assert result["rows"] == 4
    assert result["status"] == {"ok": 4}
    assert bl.main(args + ["--retry-failed"]) == 0
    assert len(calls) == 5


def test_deliverable_contract_structure_without_leaks():
    """R1: field names/types only; numbered families as patterns; no values."""
    from pathlib import Path
    from bench_experiments.oracles import load_oracle_module
    root = Path(bl.DATA)
    m = load_oracle_module("../oracles/T1-01.py", root=root)
    text = bl.deliverable_contract(m)
    assert "cost (number)" in text and "nodes (array of string)" in text
    assert "42" not in text  # ground-truth total must not leak
    m2 = load_oracle_module("../oracles/T2-01.py", root=root)
    text2 = bl.deliverable_contract(m2)
    assert "correction-line-<N>.json" in text2
    assert "correction-line-1" not in text2  # applicable items must not leak
    m3 = load_oracle_module("../oracles/T3-02.py", root=root)
    text3 = bl.deliverable_contract(m3)
    assert "ticket-incident-<N>.json" in text3
    assert "ticket-incident-0" not in text3
    assert bl.deliverable_contract(None) == ""
