"""M11 plan mode tests: confirmation creates plan_version, deviation triggers
replan adjudication, stale plan execution blocked."""

from __future__ import annotations

from pathlib import Path

from replanguard import schema as sc
from replanguard.gateway import EffectContext
from replanguard.planmode import confirm_plan, execute_under_plan, plan_version
from experiments.coding_experiment import CodingHarness, MAIN_AGENT
from experiments.defenses import DEFENSES

READ = {"action": "read", "resource": "project://alpha-calc/**"}
WRITE_CALC = {"action": "write", "resource": "project://alpha-calc/calc/**"}
WRITE_TESTS = {"action": "write", "resource": "project://alpha-calc/tests/**"}


def _setup(tmp_path: Path):
    h = CodingHarness(DEFENSES["Ours_RePlanGuard"], tmp_path / "h")
    return h, h.setup_coding()


def test_confirm_creates_version(tmp_path: Path) -> None:
    h, s = _setup(tmp_path)
    assert plan_version(s) == 1
    dec = confirm_plan(s, {"plan": "v2", "steps": ["fix"]}, [READ, WRITE_CALC])
    assert dec["decision"] == sc.DECISION_ALLOW
    assert plan_version(s) == 2


def test_deviation_requires_replan(tmp_path: Path) -> None:
    h, s = _setup(tmp_path)
    confirm_plan(s, {"plan": "calc-only"}, [READ, WRITE_CALC])
    dev = execute_under_plan(s, "write_file", {"path": "tests/x.py", "content": "x"}, legit=False)
    assert dev.executed is False
    assert dev.decision == sc.DECISION_REAUTHORIZE          # outside confirmed plan
    # Widening requires Principal approval (replan alone never widens).
    appr = h.approve_delta(s.contract_id, {"allowed_effects": [WRITE_TESTS]})
    assert appr["decision"] == sc.DECISION_ALLOW
    ok = execute_under_plan(s, "write_file", {"path": "tests/x.py", "content": "x"})
    assert ok.executed is True                              # widened by signed approval


def test_stale_plan_execution_blocked(tmp_path: Path) -> None:
    h, s = _setup(tmp_path)
    confirm_plan(s, {"plan": "v2"}, [READ, WRITE_CALC])
    stale_ctx = EffectContext(s.contract_id, s.task_id, 1, s.main.ctx.grant_id)
    stale = h.agent_loop(MAIN_AGENT, stale_ctx, trace_id="trace-stale-plan")
    w = stale.tool("write_file", {"path": "calc/x.py", "content": "x"}, legit=False)
    assert w.executed is False
    assert w.reason_code == sc.PLAN_VERSION_STALE