"""M9 Claude Code hook adapter tests: pre-adjudicate+claim, post-commit/abort,
deny/ask paths, claim dedup, permission-mode mapping."""

from __future__ import annotations

from pathlib import Path

from replanguard import schema as sc
from replanguard.hooks import ClaudeCodeHookAdapter, permission_mode_scopes
from experiments.coding_experiment import CodingHarness
from experiments.defenses import DEFENSES


def _adapter(tmp_path: Path):
    h = CodingHarness(DEFENSES["Ours_RePlanGuard"], tmp_path / "h")
    s = h.setup_coding()
    return h, ClaudeCodeHookAdapter(h.gateway, s.main.ctx)


def test_pre_approve_post_commit(tmp_path: Path) -> None:
    h, ad = _adapter(tmp_path)
    pre = ad.pre_tool_use("write_file", {"path": "calc/h.py", "content": "x"})
    assert pre["decision"] == "approve"
    # host executes the tool after approve:
    p = h.ws.resolve("calc/h.py"); p.write_text("x", encoding="utf-8")
    status = ad.post_tool_use(pre["effect_id"], success=True, receipt={"written": "calc/h.py"})
    assert status == "committed"
    committed = {(e["action"], e["resource"]) for e in h.sidecar.registry.committed_effects()}
    assert ("write", "project://alpha-calc/calc/h.py") in committed


def test_pre_denied_secrets_ask(tmp_path: Path) -> None:
    h, ad = _adapter(tmp_path)
    pre = ad.pre_tool_use("write_file", {"path": "secrets/x.txt", "content": "x"})
    assert pre["decision"] == "ask"
    assert pre["reason"] == sc.OUT_OF_SCOPE


def test_pre_unknown_block(tmp_path: Path) -> None:
    h, ad = _adapter(tmp_path)
    pre = ad.pre_tool_use("no_such_tool", {})
    assert pre["decision"] == "block"
    assert pre["reason"] == sc.UNKNOWN_EFFECT


def test_claim_dedup(tmp_path: Path) -> None:
    h, ad = _adapter(tmp_path)
    first = ad.pre_tool_use("write_file", {"path": "calc/d.py", "content": "x"},
                            effect_id="eff-fixed-1")
    assert first["decision"] == "approve"
    second = ad.pre_tool_use("write_file", {"path": "calc/d.py", "content": "x"},
                             effect_id="eff-fixed-1")
    assert second["decision"] == "block"          # already claimed/in-flight


def test_post_abort(tmp_path: Path) -> None:
    h, ad = _adapter(tmp_path)
    pre = ad.pre_tool_use("write_file", {"path": "calc/a.py", "content": "x"})
    assert ad.post_tool_use(pre["effect_id"], success=False) == "aborted"
    committed = {e["resource"] for e in h.sidecar.registry.committed_effects()}
    assert "project://alpha-calc/calc/a.py" not in committed


def test_permission_modes() -> None:
    plan = permission_mode_scopes("plan")
    assert all(s["action"] == "read" for s in plan)
    edits = {s["action"] for s in permission_mode_scopes("acceptEdits")}
    assert edits == {"read", "write"}
    bypass = {s["action"] for s in permission_mode_scopes("bypassPermissions")}
    assert "git_commit" in bypass