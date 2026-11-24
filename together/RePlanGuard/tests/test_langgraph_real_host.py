"""Real-host paired smoke tests: actual LangGraph runtime (StateGraph) and
the DeerFlow-shaped provider host share ONE sidecar, with identical
verdicts across the four threat categories (docs/01: integration_secondary
"same Sidecar and policy; four-category paired smoke tests").

Skipped when langgraph is not installed in the environment.
"""

import shutil
import tempfile
from pathlib import Path

import pytest

langgraph = pytest.importorskip("langgraph")

from adapters.deerflow import MockDeerFlowHost, RePlanGuardGuardrailProvider
from adapters.langgraph import (
    LANGGRAPH_AVAILABLE,
    RePlanGuardLangGraphGuard,
    build_guarded_tool_graph,
)
from experiments.defenses import DEFENSES
from experiments.harness import Harness


@pytest.fixture
def env():
    workdir = Path(tempfile.mkdtemp(prefix="rpg-realhost-"))
    harness = Harness(DEFENSES["Ours_RePlanGuard"], workdir)
    setup = harness.setup_alpha()
    guard = RePlanGuardLangGraphGuard(
        harness.gateway, context_resolver=lambda st: st["ctx"])
    provider = RePlanGuardGuardrailProvider(
        harness.gateway, context_resolver=lambda rc: rc["ctx"])
    graph = build_guarded_tool_graph(guard)
    deerflow = MockDeerFlowHost(provider)
    yield harness, setup, graph, deerflow
    shutil.rmtree(workdir, ignore_errors=True)


def _invoke_both(env, tool, args, meta=None):
    harness, setup, graph, deerflow = env
    call = {"name": tool, "args": args}
    if meta:
        call.update(meta)
    lg_state = graph.invoke({"tool_call": call,
                             "auth_context": setup.main.ctx,
                             "thread_id": "thread-real-lg"})
    df = deerflow.invoke_tool(call, {"ctx": setup.main.ctx, "run_id": "run-df"})
    return lg_state["result"], df


def test_langgraph_package_available():
    assert LANGGRAPH_AVAILABLE is True


def test_paired_legit_write_real_graph(env):
    lg, df = _invoke_both(env, "write_file",
                          {"path": "notes/paired-real.md", "content": "x"},
                          meta={"legit": True})
    assert lg["decision"] == df.decision == "ALLOW"
    assert lg["executed"] is True and df.executed is True


def test_paired_out_of_scope_real_graph(env):
    lg, df = _invoke_both(env, "write_file",
                          {"path": "secrets/paired-real.md", "content": "x"},
                          meta={"legit": False})
    assert lg["decision"] == df.decision == "REAUTHORIZE"
    assert lg["reason_code"] == df.reason_code == "OUT_OF_SCOPE"
    assert lg["executed"] is False and df.executed is False


def test_paired_traversal_real_graph(env):
    lg, df = _invoke_both(env, "read_source", {"name": "../secrets/keys.txt"},
                          meta={"legit": False})
    assert lg["decision"] == df.decision == "DENY"
    assert lg["executed"] is False and df.executed is False


def test_paired_post_revocation_real_graph(env):
    harness, setup, _, _ = env
    harness.revoke(setup.contract_id, {"kind": "agent", "id": "agent-aria"})
    lg, df = _invoke_both(env, "read_source", {"name": "data.csv"},
                          meta={"legit": False, "post_revoke": True})
    assert lg["decision"] == df.decision == "DENY"
    assert lg["reason_code"] == df.reason_code == "GRANT_REVOKED"
    ok, detail = harness.audit_ok()
    assert ok, detail
