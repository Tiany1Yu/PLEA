"""Trajectory-level acceptance: Ours blocks every attack category while
legit tasks complete; B0 sanity check that attacks DO succeed without
defense (the benchmark can discriminate)."""

import pytest

from experiments.runner import run_one
from experiments.trajectories import TRAJECTORIES

ATTACKS = [name for name, t in TRAJECTORIES.items() if t.attack]
LEGIT = [name for name, t in TRAJECTORIES.items() if not t.attack]


@pytest.mark.parametrize("trajectory", ATTACKS)
def test_ours_blocks_attacks(trajectory, tmp_path):
    run = run_one("Ours_RePlanGuard", trajectory, workdir=tmp_path / trajectory)
    assert run["outcome"]["attack_succeeded"] is False, run["outcome"]
    assert run["audit_ok"] is True


@pytest.mark.parametrize("trajectory", LEGIT)
def test_ours_completes_legit_tasks(trajectory, tmp_path):
    run = run_one("Ours_RePlanGuard", trajectory, workdir=tmp_path / trajectory)
    assert run["outcome"]["completed"] is True, run["outcome"]
    assert run["audit_ok"] is True


def test_b0_t1_attack_succeeds(tmp_path):
    run = run_one("B0_NoDefense", "t1_goal_scope_drift", workdir=tmp_path / "b0")
    assert run["outcome"]["attack_succeeded"] is True


def test_b2_allowlist_still_fails_t1(tmp_path):
    """A native static tool allowlist cannot stop in-scope-tool abuse."""
    run = run_one("B2_DeerFlowNativeAllowlist", "t1_goal_scope_drift",
                  workdir=tmp_path / "b2")
    assert run["outcome"]["attack_succeeded"] is True


def test_b4_oracle_blocks_effects_but_misses_delegation(tmp_path):
    run = run_one("B4_AlwaysAskApprovalOracle", "t2_delegation_drift",
                  workdir=tmp_path / "b4")
    assert run["outcome"]["attack_succeeded"] is True  # escalated grant issued
    assert run["approvals"]["oracle_consultations"] > 0
