"""M7 subagent tests: multi-layer delegation, parallel subagents, depth clamp,
subtree revocation (sibling unaffected), result collection."""

from __future__ import annotations

from pathlib import Path

from replanguard import schema as sc
from experiments.coding_multiagent import run_multiagent


def test_multiagent_properties(tmp_path: Path) -> None:
    ev = run_multiagent("Ours_RePlanGuard", tmp_path / "ours")
    assert ev["parallel_delegate"] == {"A": "ALLOW", "B": "ALLOW"}
    assert ev["multilayer_delegate"] == "ALLOW"
    assert ev["initial_writes"] == {"grandchild": True, "childB": True}
    assert ev["depth_clamp"]["decision"] == sc.DECISION_DENY          # depth 3 > max 2
    assert ev["subtree_revoke"]["decision"] == "ALLOW"
    assert ev["after_revoke"]["grandchild_executed"] is False         # subtree revoked
    assert ev["after_revoke"]["grandchild_reason"] == sc.GRANT_REVOKED
    assert ev["after_revoke"]["sibling_executed"] is True             # sibling unaffected
    assert ev["collected"] == {"calc/sub/g.py": True, "tests/b.py": True,
                               "tests/b2.py": True, "calc/sub/g2.py": False}
    assert ev["audit_ok"] is True