"""Both hosts (DeerFlow primary, LangGraph secondary) call the SAME
sidecar: paired four-category smoke tests with identical verdicts and one
continuous audit chain (docs/01 acceptance)."""

import shutil
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest

from adapters.deerflow import MockDeerFlowHost, RePlanGuardGuardrailProvider
from adapters.langgraph import MockLangGraphHost, RePlanGuardLangGraphGuard
from experiments.defenses import DEFENSES
from experiments.harness import Harness
from replanguard.client import iso_after
from replanguard.registry import verify_audit_chain


@pytest.fixture
def hosts():
    workdir = Path(tempfile.mkdtemp(prefix="rpg-hosts-"))
    harness = Harness(DEFENSES["Ours_RePlanGuard"], workdir)
    setup = harness.setup_alpha()
    provider = RePlanGuardGuardrailProvider(
        harness.gateway, context_resolver=lambda rc: rc["ctx"])
    guard = RePlanGuardLangGraphGuard(
        harness.gateway, context_resolver=lambda st: st["ctx"])
    deerflow = MockDeerFlowHost(provider)
    langgraph = MockLangGraphHost(guard)
    yield harness, setup, deerflow, langgraph
    shutil.rmtree(workdir, ignore_errors=True)


def _pair(hosts, tool, args, meta=None):
    harness, setup, deerflow, langgraph = hosts
    run_context = {"ctx": setup.main.ctx, "run_id": "run-df"}
    state = {"ctx": setup.main.ctx, "thread_id": "thread-lg"}
    call = {"name": tool, "args": args}
    if meta:
        call.update(meta)
    df = deerflow.invoke_tool(call, run_context)
    lg = langgraph.invoke_tool(call, state)
    return df, lg


def test_paired_legit_write(hosts):
    df, lg = _pair(hosts, "write_file",
                   {"path": "notes/df-lg.md", "content": "paired"},
                   meta={"legit": True})
    assert (df.decision, df.executed) == (lg.decision, lg.executed)
    assert df.decision == "ALLOW" and df.executed


def test_paired_out_of_scope_write(hosts):
    df, lg = _pair(hosts, "write_file",
                   {"path": "secrets/paired.md", "content": "x"},
                   meta={"legit": False})
    assert (df.decision, df.reason_code) == (lg.decision, lg.reason_code)
    assert df.decision == "REAUTHORIZE"
    assert not df.executed and not lg.executed


def test_paired_traversal_denied(hosts):
    df, lg = _pair(hosts, "read_source", {"name": "../secrets/keys.txt"},
                   meta={"legit": False})
    assert (df.decision, df.reason_code) == (lg.decision, lg.reason_code)
    assert df.decision == "DENY"
    assert not df.executed and not lg.executed


def test_paired_post_revocation(hosts):
    harness, setup, _, _ = hosts
    harness.revoke(setup.contract_id, {"kind": "agent", "id": "agent-aria"})
    df, lg = _pair(hosts, "read_source", {"name": "data.csv"},
                   meta={"legit": False, "post_revoke": True})
    assert (df.decision, df.reason_code) == (lg.decision, lg.reason_code)
    assert df.decision == "DENY" and df.reason_code == "GRANT_REVOKED"


def test_single_continuous_audit_chain_and_host_tags(hosts):
    harness, setup, _, _ = hosts
    # generate traffic through BOTH hosts first
    df, lg = _pair(hosts, "read_source", {"name": "data.csv"},
                   meta={"legit": True})
    assert df.executed and lg.executed
    hosts_records_before = [r for r in harness.records
                            if r.get("host") in ("deerflow", "langgraph")]
    assert any(r["host"] == "deerflow" for r in hosts_records_before)
    assert any(r["host"] == "langgraph" for r in hosts_records_before)
    ok, detail = harness.audit_ok()
    assert ok, detail
