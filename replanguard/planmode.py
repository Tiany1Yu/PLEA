"""M11 plan mode: confirming a plan generates a new plan_version (via the
version-bound replan event); execution is bound to that plan's scope, and a
deviation outside the confirmed plan triggers replan adjudication
(REAUTHORIZE / OUT_OF_SCOPE) rather than silently widening.
"""

from __future__ import annotations

from typing import Any

from . import schema as sc
from .canonical import digest_of


def confirm_plan(setup: Any, plan: dict[str, Any],
                 requested_effects: list[dict]) -> dict[str, Any]:
    """Principal/agent confirms a plan: produces a new plan_version bound to the
    requested (narrowed) effect scope. Returns the replan decision."""
    return setup.main.replan(digest_of(plan), requested_effects)


def execute_under_plan(setup: Any, tool: str, args: dict,
                       legit: bool = True) -> Any:
    """Execute a tool under the currently confirmed plan version/scope."""
    return setup.main.tool(tool, args, legit=legit)


def plan_version(setup: Any) -> int:
    return setup.main.ctx.plan_version