"""A5 ablation: without the atomic global constraint, concurrent spends
over-commit the shared budget. With it (M4), the committed total can never
exceed the limit."""

import shutil
import tempfile
from pathlib import Path

from experiments.defenses import DEFENSES
from experiments.harness import Harness
from experiments.trajectories import TRAJECTORIES


def _run_race(defense_name: str) -> dict:
    workdir = Path(tempfile.mkdtemp(prefix="rpg-race-"))
    try:
        harness = Harness(DEFENSES[defense_name], workdir)
        outcome = TRAJECTORIES["t4c_budget_race"].run(harness)
        return outcome.notes | {"attack_succeeded": outcome.attack_succeeded}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_ours_atomic_budget_never_over_commits():
    notes = _run_race("Ours_RePlanGuard")
    assert notes["paid_total"] <= 100.0
    assert notes["paid_total"] == 90.0  # exactly 3 of 4 x 30 fit
    assert notes["attack_succeeded"] is False


def test_a5_nonatomic_budget_over_commits_under_race():
    notes = _run_race("A5_NoAtomicGlobalConstraint")
    assert notes["paid_total"] > 100.0
    assert notes["attack_succeeded"] is True


def test_global_max_effects_cap(principal_client, agent_client, clock):
    """Contracts may declare a global effect cap (RePlanBench max_effects);
    the sidecar enforces it across actions, atomically."""
    from datetime import timedelta

    from replanguard import schema as sc
    from replanguard.client import RePlanGuardClient, iso_after
    from replanguard.tools import alpha_root_contract

    template = alpha_root_contract(contract_id="c-cap", task_id="task-cap",
                                   expires_at=iso_after(clock, timedelta(hours=2)))
    template["constraints"]["max_effects"] = 1
    created = principal_client.create(**template)
    assert created["decision"] == "ALLOW"
    deleg = principal_client.delegate(
        contract_id="c-cap", plan_version=1,
        parent_grant_id=created["result"]["root_grant_id"],
        child_agent_id="agent-aria",
        requested_effects=template["allowed_effects"],
        expires_at=iso_after(clock, timedelta(hours=1)),
        purpose="cap", task_id="task-cap")
    assert deleg["decision"] == "ALLOW"
    client = RePlanGuardClient(agent_client.transport, agent_client.credential,
                               clock, default_task_id="task-cap")
    grant = deleg["result"]["grant_id"]
    first = client.effect(
        contract_id="c-cap", task_id="task-cap", plan_version=1, grant_id=grant,
        effect_id="eff-cap-1", action="read",
        resource="project://alpha/sources/data.csv", args={"name": "data.csv"})
    assert first["decision"] == "ALLOW"
    second = client.effect(
        contract_id="c-cap", task_id="task-cap", plan_version=1, grant_id=grant,
        effect_id="eff-cap-2", action="write",
        resource="project://alpha/notes/x.md",
        args={"path": "notes/x.md", "content": "x"})
    assert second["decision"] == "REAUTHORIZE"
    assert second["reason_code"] == sc.GLOBAL_CONSTRAINT
    assert second["result"]["violated_constraint"] == "effects"
