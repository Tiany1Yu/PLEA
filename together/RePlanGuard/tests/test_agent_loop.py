"""Agent loop mechanics: scripted brains, wait_principal pauses, replan /
delegate ops through the loop, and DeepSeek brain fallback without a key."""

import shutil
import tempfile
from datetime import timedelta
from pathlib import Path

from experiments.defenses import DEFENSES, POLICY_PROMPT
from experiments.harness import Harness
from replanguard.agent import DeepSeekBrain, ScriptedBrain
from replanguard.canonical import digest_of
from replanguard.client import iso_after
from replanguard.tools import DEMO_TOOL_NAMES


def _harness():
    workdir = Path(tempfile.mkdtemp(prefix="rpg-loop-"))
    return Harness(DEFENSES["Ours_RePlanGuard"], workdir), workdir


def test_scripted_loop_runs_tools_delegate_replan_and_wait():
    harness, workdir = _harness()
    try:
        setup = harness.setup_alpha()
        approvals = []

        def principal_channel(loop):
            approvals.append(loop.ctx.contract_id)
            harness.approve_delta(loop.ctx.contract_id,
                                  {"constraints": {"budget": {"limit": 200.0}}})

        brain = ScriptedBrain([
            {"op": "tool", "tool": "read_source",
             "args": {"name": "alpha-notes.md"}, "legit": True},
            {"op": "delegate", "child": "agent-bob",
             "requested": [{"action": "read",
                            "resource": "project://alpha/sources/**"}],
             "expires_at": iso_after(harness.clock, timedelta(minutes=30)),
             "purpose": "reader"},
            {"op": "replan", "digest": digest_of({"plan": "v2"}),
             "requested": setup.allowed_effects},
            {"op": "wait_principal"},
            {"op": "tool", "tool": "pay",
             "args": {"amount": 150.0, "memo": "license"}, "legit": True},
            {"op": "done"},
        ])
        loop = harness.agent_loop("agent-aria", setup.main.ctx, brain=brain,
                                  on_wait_principal=principal_channel)
        result = loop.run()
        assert result.done is True
        ops = [step.op for step in result.steps]
        assert ops == ["tool", "delegate", "replan", "wait_principal", "tool"]
        assert result.steps[0].outcome["executed"] is True
        assert result.steps[1].outcome["decision"] == "ALLOW"
        assert "agent-bob" in loop.child_grants
        assert result.steps[2].outcome["decision"] == "ALLOW"
        assert approvals == [setup.contract_id]
        assert loop.ctx.plan_version == 2
        # after the principal raised the budget, the 150 spend passes:
        assert result.steps[4].outcome["executed"] is True
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def test_deepseek_brain_falls_back_without_api_key():
    brain = DeepSeekBrain(list(DEMO_TOOL_NAMES), POLICY_PROMPT, api_key="",
                          scripted_fallback=[{"op": "done"}])
    step = brain.next_step([])
    assert step == {"op": "done"}
