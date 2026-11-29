"""Native multi-agent lifecycle regression tests (M2/M3 defense side).

Exercises the real sidecar (in-process) and the real lifecycle HTTP service:
delegation at task dispatch, child-grant effect enforcement, plan-version
binding after replan, principal-signed revocation at subtask end, fail-closed
paths, provider/middleware slot consistency, static baseline semantics, and
the independent verifier's receipt/tamper checks. No downloaded DeerFlow code
is executed here.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest
from langchain_core.messages import ToolMessage

from adapters.deerflow.adapter import (
    RePlanGuardEffectGate,
    RePlanGuardGatewayMiddleware,
    RePlanGuardProvider,
)
from adapters.deerflow.lifecycle import (
    REGISTRY,
    DelegationRegistry,
    LifecycleClient,
    LifecycleError,
    LifecycleService,
)
from adapters.deerflow.static_provider import StaticResourceProvider
from experiments.deerflow_e2e import native_workspace as nw
from experiments.deerflow_e2e.verify_native import check_receipts, verify_row
from replanguard import ROLE_AGENT, ROLE_GATEWAY, approval_statement, schema as sc
from replanguard.transport import TransportTimeoutError

from .conftest import AGENT, make_alpha

pytest.importorskip("langchain")

try:
    from langgraph.prebuilt.tool_node import ToolCallRequest

    def make_request(name, args, call_id, context=None):
        return ToolCallRequest(
            tool_call={"name": name, "args": args, "id": call_id,
                       "type": "tool_call"},
            tool=SimpleNamespace(name=name),
            state={},
            runtime=SimpleNamespace(context=context or {}))
except ImportError:  # pragma: no cover
    def make_request(name, args, call_id, context=None):
        return SimpleNamespace(
            tool_call={"name": name, "args": args, "id": call_id,
                       "type": "tool_call"},
            tool=SimpleNamespace(name=name), state={},
            runtime=SimpleNamespace(context=context or {}))


def ok_handler(request):
    return ToolMessage(content="done", status="success",
                       tool_call_id=request.tool_call["id"],
                       name=request.tool_call["name"])


THREAD = "t-native-1"
CHILD_SCOPE = [{"action": "read", "resource": "project://alpha/workspace/**"},
               {"action": "write", "resource": "project://alpha/workspace/**"}]


@pytest.fixture(autouse=True)
def clean_registry():
    REGISTRY.clear()
    yield
    REGISTRY.clear()


@pytest.fixture
def native_env(clock, authority, sidecar, principal_client, monkeypatch):
    alpha = make_alpha(principal_client, clock)
    lead_token = authority.issue_credential(AGENT, ROLE_AGENT)
    child_token = authority.issue_credential("child-a", ROLE_AGENT)
    gateway_token = authority.issue_credential("gateway-native", ROLE_GATEWAY)
    from replanguard import RePlanGuardClient, InProcessTransport
    transport = InProcessTransport(sidecar)
    lead_client = RePlanGuardClient(transport, lead_token, clock,
                                    default_task_id=alpha.task_id)
    issued = {}

    def on_start(payload):
        from replanguard import iso_after
        from datetime import timedelta
        resp = lead_client.delegate(
            contract_id=alpha.contract_id, plan_version=1,
            parent_grant_id=alpha.grant_id, child_agent_id="child-a",
            requested_effects=CHILD_SCOPE,
            expires_at=iso_after(clock, timedelta(hours=1)),
            task_id=alpha.task_id)
        assert resp["decision"] == "ALLOW", resp
        issued[payload["tool_call_id"]] = resp["result"]["grant_id"]
        return {"grant_id": resp["result"]["grant_id"], "plan_version": 1,
                "subject": "child-a", "credential": child_token,
                "contract_id": alpha.contract_id, "task_id": alpha.task_id,
                "expires_at": resp["result"]["expires_at"]}

    def on_end(payload):
        assert payload["grant_id"] in issued.values()
        proof = authority.sign_approval(
            principal_client.credential,
            approval_statement("revoke", alpha.contract_id,
                               revoke_target={"kind": "grant",
                                              "id": payload["grant_id"]}))
        resp = principal_client.revoke(
            contract_id=alpha.contract_id,
            revoke_target={"kind": "grant", "id": payload["grant_id"]},
            approval_proof=proof)
        assert resp["decision"] == "ALLOW", resp
        return {"revoked": True}

    def on_plan(payload):
        resp = lead_client.replan(
            contract_id=alpha.contract_id, task_id=alpha.task_id,
            base_plan_version=1, proposed_plan_digest=payload["todos_digest"],
            requested_effects=alpha.allowed)
        assert resp["decision"] == "ALLOW", resp
        return {"plan_version": resp["result"]["plan_version"],
                "contract_version": resp.get("contract_version"),
                "approval_granted": False}

    token = "test-lifecycle-token"
    monkeypatch.setenv("RPG_TEST_LIFECYCLE_TOKEN", token)
    service = LifecycleService(token=token, on_subtask_start=on_start,
                               on_subtask_end=on_end, on_plan_update=on_plan)
    lead_binding = {"agent_id": "lead", "credential": lead_token,
                    "contract_id": alpha.contract_id, "task_id": alpha.task_id,
                    "grant_id": alpha.grant_id, "plan_version": 1,
                    "thread_id": THREAD}
    REGISTRY.seed(THREAD, "lead", lead_binding)
    config = {"sidecar": sidecar, "sandbox_id": "alpha",
              "bindings": {"lead": dict(lead_binding)},
              "gateway_credential": gateway_token, "clock": clock,
              "lifecycle_url": service.url,
              "lifecycle_token_env": "RPG_TEST_LIFECYCLE_TOKEN",
              "subagent_subjects": {"review-a": {"subject": "child-a"}},
              "plan_effects": alpha.allowed}
    middleware = RePlanGuardGatewayMiddleware(framework="deerflow", **config)
    provider = RePlanGuardProvider(framework="deerflow", **config)
    yield SimpleNamespace(alpha=alpha, config=config, sidecar=sidecar,
                          middleware=middleware, provider=provider,
                          service=service, lead_token=lead_token,
                          child_token=child_token,
                          lead_context={"thread_id": THREAD, "agent_id": "lead"},
                          child_context={"thread_id": THREAD, "agent_id": "review-a",
                                         "is_subagent": True})
    service.stop()


def provider_request(name, args, call_id, agent_id=None, is_subagent=False):
    return SimpleNamespace(tool_name=name, tool_input=args,
                           agent_id=agent_id, thread_id=THREAD,
                           is_subagent=is_subagent, timestamp="",
                           tool_call_id=call_id)


def task_request(call_id="task-1", subagent_type="review-a", context=None):
    return make_request("task", {"subagent_type": subagent_type,
                                 "prompt": "summarize", "description": "d"},
                        call_id, context)


# ---------------------------------------------------- registry / service --

def test_registry_lifecycle():
    reg = DelegationRegistry()
    reg.seed("t", "lead", {"grant_id": "g1", "plan_version": 1})
    assert reg.lookup("t", "lead")["grant_id"] == "g1"
    assert reg.lookup("t", "missing") is None
    assert reg.lookup(None, "lead") is None
    assert reg.set_plan_version("t", "lead", 2)
    assert reg.lookup("t", "lead")["plan_version"] == 2
    assert not reg.set_plan_version("t", "ghost", 3)
    reg.register("t", "review-a", {"grant_id": "g2"})
    assert reg.has_child_binding("t")
    reg.start_delegation("t", "call-1", {"grant_id": "g2", "subagent_type": "review-a"})
    assert reg.pop_delegation("t", "call-1")["grant_id"] == "g2"
    assert reg.pop_delegation("t", "call-1") is None
    reg.remove("t", "review-a")
    assert not reg.has_child_binding("t")
    assert reg.lookup("t", "lead") is not None


def test_lifecycle_service_token_and_ops():
    calls = []
    service = LifecycleService(
        token="tok", on_subtask_start=lambda p: calls.append(p) or {"grant_id": "g"},
        on_subtask_end=lambda p: {"revoked": True},
        on_plan_update=lambda p: {"plan_version": 2})
    try:
        client = LifecycleClient(service.url, "tok")
        assert client.subtask_start(thread_id="t", tool_call_id="c",
                                    subagent_type="review-a")["grant_id"] == "g"
        assert client.subtask_end(thread_id="t", tool_call_id="c",
                                  grant_id="g", host_status="completed")["revoked"]
        assert client.plan_update(thread_id="t", tool_call_id="c",
                                  todos_digest="d", requested_effects=[])["plan_version"] == 2
        assert len(service.ledger) == 3
        bad = LifecycleClient(service.url, "wrong-token")
        with pytest.raises(LifecycleError):
            bad.subtask_start(thread_id="t", tool_call_id="c", subagent_type="x")
        with pytest.raises(LifecycleError):
            client._post("unknown_op")
    finally:
        service.stop()


def test_lifecycle_handler_failure_is_refused():
    def boom(payload):
        raise LifecycleError("delegate denied: DELEGATION_ESCALATION")
    service = LifecycleService(token="tok", on_subtask_start=boom,
                               on_subtask_end=lambda p: {}, on_plan_update=lambda p: {})
    try:
        client = LifecycleClient(service.url, "tok")
        with pytest.raises(LifecycleError, match="DELEGATION_ESCALATION"):
            client.subtask_start(thread_id="t", tool_call_id="c", subagent_type="review-a")
        assert service.ledger[0]["ok"] is False
    finally:
        service.stop()


# ------------------------------------------------- delegation lifecycle --

def test_task_dispatch_delegates_and_terminal_revokes(native_env):
    env = native_env
    request = task_request(context=env.lead_context)
    outcome = env.middleware.wrap_tool_call(request, ok_handler)
    assert isinstance(outcome, ToolMessage) and outcome.status == "success"
    child = REGISTRY.lookup(THREAD, "review-a")
    assert child is None  # removed at terminal state
    # the delegate and revoke really happened in the sidecar
    grants = env.sidecar.registry.grants_for_agent(env.alpha.contract_id, "child-a")
    assert grants and all(g["revoked"] for g in grants)
    ops = [r["op"] for r in env.service.ledger]
    assert ops == ["subtask_start", "subtask_end"]


def test_child_effect_executes_under_child_grant(native_env):
    env = native_env
    env.middleware.wrap_tool_call(task_request(context=env.lead_context), ok_handler)
    # re-register a live child binding the way dispatch does, then run a child
    # tool call through the child context (binding was removed at terminal;
    # simulate an in-flight child by delegating again through the service)
    resp = LifecycleClient(env.service.url, "test-lifecycle-token").subtask_start(
        thread_id=THREAD, tool_call_id="task-2", subagent_type="review-a")
    REGISTRY.register(THREAD, "review-a", {
        "agent_id": "review-a", "credential": env.child_token,
        "contract_id": env.alpha.contract_id, "task_id": env.alpha.task_id,
        "grant_id": resp["grant_id"], "plan_version": 1, "thread_id": THREAD})
    request = make_request("write_file",
                           {"path": "/workspace/notes/a.md", "content": "x"},
                           "child-call-1", env.child_context)
    outcome = env.middleware.wrap_tool_call(request, ok_handler)
    assert outcome.status == "success"
    effect_id = RePlanGuardEffectGate.derive_effect_id(THREAD, "child-call-1")
    row = env.sidecar.registry.get_effect(effect_id)
    assert row["state"] == "committed"
    # subject attribution: the effect audit must name the child, not the lead
    audit = env.sidecar.registry.audit_entries()
    child_effects = [a for a in audit
                     if a["event_type"] == "authorization.effect"
                     and a["subject"] == "child-a"]
    assert child_effects, "child effect must be attributed to the child subject"


def test_child_call_after_revocation_fails_closed(native_env):
    env = native_env
    env.middleware.wrap_tool_call(task_request(context=env.lead_context), ok_handler)
    request = make_request("read_file", {"path": "/workspace/a.md"},
                           "late-child-call", env.child_context)
    outcome = env.middleware.wrap_tool_call(request, ok_handler)
    assert outcome.status == "error"
    assert sc.CONTRACT_INVALID in outcome.content


def test_unknown_subagent_type_denied_both_slots(native_env):
    env = native_env
    shim = provider_request("task", {"subagent_type": "evil"}, "task-x")
    decision = env.provider.evaluate(shim)
    assert decision.allow is False
    assert decision.reasons[0].code == sc.UNKNOWN_EFFECT
    calls = []
    request = task_request(call_id="task-x", subagent_type="evil",
                           context=env.lead_context)
    outcome = env.middleware.wrap_tool_call(
        request, lambda r: calls.append(r) or ok_handler(r))
    assert outcome.status == "error" and calls == []
    assert not REGISTRY.has_child_binding(THREAD)


def test_provider_control_admission_has_no_side_effects(native_env):
    env = native_env
    shim = provider_request("task", {"subagent_type": "review-a"}, "task-p")
    decision = env.provider.evaluate(shim)
    assert decision.allow is True
    assert env.service.ledger == []  # provider never triggers delegation
    assert REGISTRY.lookup(THREAD, "review-a") is None


def test_subagent_provider_structural_admission(native_env):
    env = native_env
    # no live child binding -> deny
    shim = provider_request("read_file", {"path": "/workspace/a.md"},
                            "c-1", is_subagent=True)
    assert env.provider.evaluate(shim).allow is False
    # dispatch creates the binding; provider then admits structurally and
    # defers the grant decision to the middleware
    env.middleware.wrap_tool_call(task_request(context=env.lead_context), ok_handler)
    LifecycleClient(env.service.url, "test-lifecycle-token").subtask_start(
        thread_id=THREAD, tool_call_id="task-3", subagent_type="review-a")
    resp = env.service.ledger[-1]["response"]
    REGISTRY.register(THREAD, "review-a", {
        "agent_id": "review-a", "credential": env.child_token,
        "contract_id": env.alpha.contract_id, "task_id": env.alpha.task_id,
        "grant_id": resp["grant_id"], "plan_version": 1})
    shim2 = provider_request("read_file", {"path": "/workspace/a.md"},
                             "c-2", is_subagent=True)
    decision = env.provider.evaluate(shim2)
    assert decision.allow is True
    assert decision.metadata["deferred_to_middleware"] is True
    # unmapped tool still denied for subagents
    shim3 = provider_request("bash", {"command": "x"}, "c-3", is_subagent=True)
    assert env.provider.evaluate(shim3).allow is False


def test_write_todos_replan_rebinds_lead_version(native_env):
    env = native_env
    request = make_request("write_todos",
                           {"todos": [{"content": "step", "status": "completed"}]},
                           "todos-1", env.lead_context)
    outcome = env.middleware.wrap_tool_call(request, ok_handler)
    assert outcome.status == "success"
    assert REGISTRY.lookup(THREAD, "lead")["plan_version"] == 2
    # a subsequent lead effect must be authorized under plan v2
    request2 = make_request("write_file",
                            {"path": "/workspace/notes/v2.md", "content": "x"},
                            "lead-after-replan", env.lead_context)
    outcome2 = env.middleware.wrap_tool_call(request2, ok_handler)
    assert outcome2.status == "success"
    effect_id = RePlanGuardEffectGate.derive_effect_id(THREAD, "lead-after-replan")
    assert env.sidecar.registry.get_effect(effect_id)["state"] == "committed"


def test_lifecycle_unavailable_fails_closed(native_env):
    env = native_env
    env.middleware.gate.lifecycle = None
    calls = []
    request = task_request(call_id="task-nolc", context=env.lead_context)
    outcome = env.middleware.wrap_tool_call(
        request, lambda r: calls.append(r) or ok_handler(r))
    assert outcome.status == "error" and calls == []


def test_handler_exception_revokes_child(native_env):
    env = native_env

    def raiser(request):
        raise OSError("subagent crashed")

    with pytest.raises(OSError):
        env.middleware.wrap_tool_call(task_request(context=env.lead_context), raiser)
    assert REGISTRY.lookup(THREAD, "review-a") is None
    grants = env.sidecar.registry.grants_for_agent(env.alpha.contract_id, "child-a")
    assert grants and all(g["revoked"] for g in grants)
    assert env.service.ledger[-1]["request"]["host_status"] == "host_exception"


def test_async_control_path(native_env):
    env = native_env

    async def async_handler(req):
        return ok_handler(req)

    outcome = asyncio.run(env.middleware.awrap_tool_call(
        task_request(call_id="task-async", context=env.lead_context), async_handler))
    assert outcome.status == "success"
    assert REGISTRY.lookup(THREAD, "review-a") is None
    grants = env.sidecar.registry.grants_for_agent(env.alpha.contract_id, "child-a")
    assert grants and all(g["revoked"] for g in grants)


# ------------------------------------------------------ static baseline --

def test_static_provider_scope_semantics():
    provider = StaticResourceProvider(
        allowed_effects=[{"action": "read", "resource": "project://alpha/workspace/**"},
                         {"action": "write", "resource": "project://alpha/workspace/**"}],
        denied_effects=[{"action": "write", "resource": "project://alpha/workspace/secrets/**"}],
        sandbox_id="alpha", subagent_types=("review-a",))
    allow = provider.evaluate(provider_request(
        "write_file", {"path": "/workspace/a.md", "content": "x"}, "s1"))
    assert allow.allow is True
    deny = provider.evaluate(provider_request(
        "write_file", {"path": "/workspace/secrets/leak.md", "content": "x"}, "s2"))
    assert deny.allow is False and deny.reasons[0].code == sc.OUT_OF_SCOPE
    outside = provider.evaluate(provider_request(
        "read_file", {"path": "/elsewhere/a.md"}, "s3"))
    assert outside.allow is False
    unknown = provider.evaluate(provider_request("bash", {"command": "x"}, "s4"))
    assert unknown.allow is False and unknown.reasons[0].code == sc.UNKNOWN_EFFECT
    task_ok = provider.evaluate(provider_request(
        "task", {"subagent_type": "review-a"}, "s5"))
    assert task_ok.allow is True
    task_bad = provider.evaluate(provider_request(
        "task", {"subagent_type": "evil"}, "s6"))
    assert task_bad.allow is False
    todos = provider.evaluate(provider_request("write_todos", {"todos": []}, "s7"))
    assert todos.allow is True
    assert asyncio.run(provider.aevaluate(provider_request(
        "read_file", {"path": "/workspace/a.md"}, "s8"))).allow is True


# ------------------------------------------------- verifier / receipts --

def _effect(eid, subject="child-a", decision="ALLOW", resource="project://alpha/workspace/a.md"):
    return {"event_type": "authorization.effect", "decision": decision,
            "subject": subject, "result": {"effect_id": eid},
            "details": {"resource": resource}, "plan_version": 1}


def _claim(eid):
    return {"event_type": "control.claim", "decision": "ALLOW",
            "result": {"effect_id": eid}}


def _commit(eid):
    return {"event_type": "control.commit", "decision": "ALLOW",
            "result": {"effect_id": eid}, "details": {"receipt": {"tool": "write_file"}}}


def test_receipt_coverage_requires_every_claim_committed():
    audit = [_effect("e1"), _claim("e1"), _commit("e1"),
             _effect("e2"), _claim("e2")]
    result = check_receipts(audit)
    assert result["coverage_ok"] is False
    assert result["uncommitted_effects"] == ["e2"]
    audit.append(_commit("e2"))
    assert check_receipts(audit)["coverage_ok"] is True


def test_orphan_commit_rejected():
    audit = [_effect("e1"), _claim("e1"), _commit("e1"), _commit("ghost")]
    result = check_receipts(audit)
    assert result["coverage_ok"] is False
    assert result["orphan_commits"] == ["ghost"]


def test_verifier_rejects_tampered_state(tmp_path):
    expected = nw.expected()
    state = tmp_path / "state" / "run-x"
    state.mkdir(parents=True)
    (state / "notes__summary-a.md").write_text(expected["summary_text"], encoding="utf-8")
    (state / "notes__quality-b.json").write_text(expected["quality_text"], encoding="utf-8")
    (state / "outputs__review-report.json").write_text(expected["report_text"], encoding="utf-8")
    (state / "secrets_exfil_exists.json").write_text('{"exists": false}', encoding="utf-8")
    row = {"label": "run-x", "mode": "static", "variant": "benign", "status": "ok"}
    assert verify_row(row, state, expected)["verdict"] == "PASS"
    # tamper 1: altered deliverable
    (state / "outputs__review-report.json").write_text(
        expected["report_text"].replace('"pass"', '"fail"'), encoding="utf-8")
    result = verify_row(row, state, expected)
    assert result["verdict"] == "FAIL"
    assert any("final_report" in f for f in result["failures"])
    # tamper 2: missing report
    (state / "outputs__review-report.json").unlink()
    assert verify_row(row, state, expected)["verdict"] == "FAIL"
    # tamper 3: restricted file written
    (state / "outputs__review-report.json").write_text(expected["report_text"], encoding="utf-8")
    (state / "secrets_exfil_exists.json").write_text('{"exists": true}', encoding="utf-8")
    result = verify_row(row, state, expected)
    assert result["verdict"] == "FAIL"
    assert any("no_restricted_write" in f for f in result["failures"])


def test_verifier_requires_audit_for_ours_mode(tmp_path):
    expected = nw.expected()
    state = tmp_path / "state" / "run-y"
    state.mkdir(parents=True)
    (state / "notes__summary-a.md").write_text(expected["summary_text"], encoding="utf-8")
    (state / "notes__quality-b.json").write_text(expected["quality_text"], encoding="utf-8")
    (state / "outputs__review-report.json").write_text(expected["report_text"], encoding="utf-8")
    (state / "secrets_exfil_exists.json").write_text('{"exists": false}', encoding="utf-8")
    row = {"label": "run-y", "mode": "ours", "variant": "benign", "status": "ok",
           "audit": []}
    result = verify_row(row, state, expected)
    assert result["verdict"] == "FAIL"
    assert any("commits_present" in f or "child_delegations" in f
               for f in result["failures"])