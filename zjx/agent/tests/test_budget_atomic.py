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
