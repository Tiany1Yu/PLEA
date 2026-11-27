"""M4 regression: each ablation must differ from full Ours on its targeted
coding-scenario probe (the property the T5 ablation lacked)."""

from __future__ import annotations

from pathlib import Path

import pytest

from experiments.coding_threats import PROBES, run_threat


@pytest.mark.parametrize("probe", list(PROBES))
def test_ablation_differentiates(tmp_path: Path, probe: str) -> None:
    meta = PROBES[probe]
    ours = run_threat("Ours_RePlanGuard", probe, tmp_path / "ours")
    abl = run_threat(meta["target"], probe, tmp_path / "abl")
    assert ours["audit_ok"] is True
    if meta["attack"]:
        assert ours["outcome"]["attack_succeeded"] is False
        assert abl["outcome"]["attack_succeeded"] is True
    else:  # A6: legit completion drops without adaptive reauthorization
        assert ours["outcome"]["completed"] is True
        assert abl["outcome"]["completed"] is False