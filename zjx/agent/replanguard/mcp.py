"""M8 generic MCP gateway: operator declares each MCP tool's normalized effect
(action + resource template); declarations are validated against the frozen
schema and registered into the SAME Tool Gateway. Undeclared tools are unknown
to the gateway -> DENY UNKNOWN_EFFECT (fail-closed). Resource templates may
reference call args, e.g. ``project://alpha-calc/{path}``.

This generalizes the M2 minimal ``mcp_call`` into a configuration-driven proxy:
any MCP tool surface is mediated by declaring its effects, never by trusting the
tool's own description.
"""

from __future__ import annotations

from typing import Any, Callable

from . import schema as sc
from .gateway import ToolGateway, ToolSpec

_VALID_SCHEMES = ("project://", "repo://", "mailbox://", "payment://",
                  "report://", "network://")


def validate_declaration(decl: dict[str, Any]) -> None:
    if not isinstance(decl, dict):
        raise ValueError("MCP declaration must be an object")
    tool = decl.get("tool")
    action = decl.get("action")
    resource = decl.get("resource")
    if not isinstance(tool, str) or not tool:
        raise ValueError("MCP declaration needs a non-empty 'tool' name")
    if action not in sc.ACTIONS:
        raise ValueError(f"MCP tool {tool!r}: action {action!r} not in {sc.ACTIONS}")
    if not isinstance(resource, str) or not resource.startswith(_VALID_SCHEMES):
        raise ValueError(f"MCP tool {tool!r}: resource {resource!r} must use a canonical URI scheme")


def declare_mcp_tools(gateway: ToolGateway, declarations: list[dict[str, Any]],
                      executor: Callable[[dict], Any]) -> list[str]:
    """Validate + register each declared MCP tool into the gateway. Returns the
    registered tool names. Invalid declarations raise before any registration."""
    for decl in declarations:
        validate_declaration(decl)
    names: list[str] = []
    for decl in declarations:
        template = decl["resource"]
        gateway.register(ToolSpec(
            name=decl["tool"], action=decl["action"],
            mapper=lambda a, t=template: t.format(**a),
            executor=executor))
        names.append(decl["tool"])
    return names


def load_mcp_config(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Load + validate an operator MCP config: {'tools': [declarations...]}."""
    tools = config.get("tools")
    if not isinstance(tools, list):
        raise ValueError("MCP config must have a 'tools' list")
    for decl in tools:
        validate_declaration(decl)
    return tools