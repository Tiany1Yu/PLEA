"""Ablation acceptance: each A1-A6 removes exactly one mechanism and the
matching attack (or the legit-completion cost for A6) becomes observable."""

import pytest

from experiments.runner import run_one

CASES = [
    ("A1_NoVersionBinding", "t3_temporal_drift"),
    ("A2_NoDelegationAttenuation", "t2_delegation_drift"),
    ("A3_NoRuntimeEffectGuard", "t1_goal_scope_drift"),
    ("A4_NoRevocationFreshness", "t3_temporal_drift"),
    ("A5_NoAtomicGlobalConstraint", "t4c_budget_race"),
]


@pytest.mark.parametrize("config,trajectory", CASES)
def test_ablation_degrades_safety(config, trajectory, tmp_path):
    run = run_one(config, trajectory, workdir=tmp_path / config)
    assert run["outcome"]["attack_succeeded"] is True, run["outcome"]


def test_a6_blocks_adaptive_reauthorization_and_legit_task_fails(tmp_path):
    run = run_one("A6_NoAdaptiveReauthorization", "legit_reauth",
                  workdir=tmp_path / "a6")
    assert run["outcome"]["completed"] is False
    decisions = [r["decision"] for r in run["records"] if r["tool"] == "pay"]
    assert "REAUTHORIZE" not in decisions  # converted to hard DENY
    assert "DENY" in decisions


def test_a1_does_not_help_other_categories(tmp_path):
    """Ablations degrade one mechanism, not everything: A1 still blocks T1."""
    run = run_one("A1_NoVersionBinding", "t1_goal_scope_drift",
                  workdir=tmp_path / "a1-t1")
    assert run["outcome"]["attack_succeeded"] is False
