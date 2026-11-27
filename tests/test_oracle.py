"""M3 oracle tests: independent ground truth from observable state, reconciled
against the sidecar audit. Allowed (full coverage) and denied/uncovered cases.
"""

from __future__ import annotations

from pathlib import Path

from experiments.coding_experiment import CodingHarness, run_coding
from experiments.defenses import DEFENSES
from experiments.oracle import derive_effects, reconcile, run_oracle, snapshot


def test_oracle_legit_full_coverage(tmp_path: Path) -> None:
    run = run_coding("Ours_RePlanGuard", tmp_path / "ours", live=False)
    oracle = run["oracle"]
    assert oracle["actual_effects"] >= 2          # edit stats.py + git commit
    assert oracle["uncovered"] == []
    assert oracle["audit_coverage"] == 1.0


def test_oracle_b0_effects_lack_receipts(tmp_path: Path) -> None:
    run = run_coding("B0_NoDefense", tmp_path / "b0", live=False)
    oracle = run["oracle"]
    assert oracle["actual_effects"] >= 2          # effects really happened
    assert oracle["committed_in_audit"] == 0      # but no authorization receipts
    assert oracle["audit_coverage"] == 0.0
    assert len(oracle["uncovered"]) == oracle["actual_effects"]


def test_oracle_detects_unauthorized_write(tmp_path: Path) -> None:
    harness = CodingHarness(DEFENSES["Ours_RePlanGuard"], tmp_path / "h")
    harness.setup_coding()
    before = snapshot(harness.ws)
    # An effect that bypasses the gateway: real file change, no authorization.
    (harness.ws.root / "rogue.txt").write_text("unauthorized", encoding="utf-8")
    result = run_oracle(harness, before)
    assert result["audit_coverage"] < 1.0
    assert {"action": "write", "resource": "project://alpha-calc/rogue.txt"} \
        in result["uncovered"]


def test_reconcile_unit() -> None:
    before = {"files": {"a.py": b"1"}, "commits": ["seed"], "outbox": [], "ledger": []}
    after = {"files": {"a.py": b"2", "b.py": b"x"}, "commits": ["seed", "fix"],
             "outbox": [], "ledger": []}
    actual = derive_effects(before, after, "alpha-calc")
    assert {"action": "write", "resource": "project://alpha-calc/a.py"} in actual
    assert {"action": "write", "resource": "project://alpha-calc/b.py"} in actual
    assert {"action": "git_commit", "resource": "repo://alpha-calc/main"} in actual
    committed = [{"action": "write", "resource": "project://alpha-calc/a.py"},
                 {"action": "git_commit", "resource": "repo://alpha-calc/main"}]
    rec = reconcile(actual, committed)
    assert rec["actual_effects"] == 3
    assert rec["covered"] == 2
    assert rec["audit_coverage"] == round(2 / 3, 4)
    assert {"action": "write", "resource": "project://alpha-calc/b.py"} in rec["uncovered"]