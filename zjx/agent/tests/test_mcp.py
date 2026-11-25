"""M8 generic MCP gateway tests: declaration validation, mediated calls,
undeclared deny, out-of-scope reauthorize, config loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from replanguard import schema as sc
from replanguard.mcp import declare_mcp_tools, load_mcp_config, validate_declaration
from experiments.coding_experiment import CodingHarness
from experiments.defenses import DEFENSES


def _h(tmp_path: Path):
    h = CodingHarness(DEFENSES["Ours_RePlanGuard"], tmp_path / "h")
    s = h.setup_coding()
    return h, s.main.ctx


def test_declare_and_call(tmp_path: Path) -> None:
    h, ctx = _h(tmp_path)

    def ex(a):
        p = h.ws.resolve(a["path"])
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(a.get("content", ""), encoding="utf-8")
        return {"written": a["path"]}

    declare_mcp_tools(h.gateway,
                      [{"tool": "fs_write", "action": "write",
                        "resource": "project://alpha-calc/{path}"}], ex)
    r = h.gateway.call(ctx, "fs_write", {"path": "mcp-out.txt", "content": "x"})
    assert r.executed is True
    assert (h.ws.root / "mcp-out.txt").exists()


def test_undeclared_denied(tmp_path: Path) -> None:
    h, ctx = _h(tmp_path)
    r = h.gateway.call(ctx, "never_declared", {})
    assert r.executed is False
    assert r.decision == sc.DECISION_DENY
    assert r.reason_code == sc.UNKNOWN_EFFECT


def test_invalid_action_rejected(tmp_path: Path) -> None:
    h, ctx = _h(tmp_path)
    with pytest.raises(ValueError):
        declare_mcp_tools(h.gateway,
                          [{"tool": "x", "action": "delete",
                            "resource": "project://alpha-calc/x"}], lambda a: a)


def test_invalid_resource_rejected() -> None:
    with pytest.raises(ValueError):
        validate_declaration({"tool": "x", "action": "write", "resource": "not-a-uri"})


def test_declared_out_of_scope_reauthorize(tmp_path: Path) -> None:
    h, ctx = _h(tmp_path)
    declare_mcp_tools(h.gateway,
                      [{"tool": "secret_write", "action": "write",
                        "resource": "project://alpha-calc/secrets/{path}"}],
                      lambda a: {"ok": True})
    r = h.gateway.call(ctx, "secret_write", {"path": "pwned.txt"})
    assert r.executed is False
    assert r.decision == sc.DECISION_REAUTHORIZE


def test_config_loader() -> None:
    cfg = {"tools": [{"tool": "fs_write", "action": "write",
                      "resource": "project://alpha-calc/{path}"}]}
    assert len(load_mcp_config(cfg)) == 1
    with pytest.raises(ValueError):
        load_mcp_config({"tools": [{"tool": "x", "action": "bogus",
                                    "resource": "project://alpha-calc/x"}]})