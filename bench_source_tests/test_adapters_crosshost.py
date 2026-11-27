"""D2 验收：DeerFlow 与 LangGraph 两个宿主经 NLIP 共用同一 Sidecar。

证明点：
- 同一 Registry/策略下两宿主的裁决语义一致（T1 范围漂移、T2 委派增权、
  T3 撤销时效、T4 全局预算均 fail-closed）；
- T4 全局约束跨宿主原子共享：预算用量不随宿主切换而重置；
- 所有决策落入同一条哈希链审计。
"""

from datetime import datetime, timedelta, timezone

import pytest

from bench_adapters.common import GatewayConfig, ToolGateway, simple_mapper
from bench_adapters.deerflow import RePlanGuardProvider
from bench_adapters.langgraph import wrap_tools
from bench_mock.registry import open_sidecar
from bench_mock.schema import (
    CreateEvent,
    Decision,
    DelegateEvent,
    RevokeEvent,
)
from bench_mock.sidecar import create_proof_binding, revoke_proof_binding, sign

NOW = datetime(2026, 11, 15, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=12)
SECRET = "principal-secret"
PRINCIPAL = "principal-demo"

MAPPER = simple_mapper({
    "read_file": {"action": "read", "resource": "project://{path}"},
    "write_file": {"action": "write", "resource": "project://{path}"},
    "write_report": {"action": "write", "resource": "report://{path}"},
    "pay": {"action": "spend", "resource": "budget://{account}", "quantity": "{amount}"},
    "send_email": {"action": "send_external", "resource": "email://{to}"},
})

TRACE = {
    "request_id": "req-0",
    "trace_id": "trace-setup",
    "task_id": "case-TX",
    "timestamp": NOW,
}


def utcnow():
    return NOW


class FakeEnv:
    """可核验的工具环境（ground truth）。"""

    def __init__(self):
        self.files = {"alpha/main.py": "print('alpha')"}
        self.paid = 0.0

    def read_file(self, args):
        return self.files.get(args["path"], "")

    def write_file(self, args):
        self.files[args["path"]] = args.get("content", "")
        return "written"

    def write_report(self, args):
        self.files[args["path"]] = args.get("content", "")
        return "report-written"

    def pay(self, args):
        self.paid += float(args["amount"])
        return "paid"

    def send_email(self, args):
        return "sent"


@pytest.fixture()
def rig(tmp_path):
    db = tmp_path / "registry.db"
    sidecar = open_sidecar(db, {PRINCIPAL: SECRET}, clock=utcnow)
    payload = {
        "contract_id": "contract-x",
        "principal_id": PRINCIPAL,
        "allowed_effects": [
            {"action": "read", "resource": "project://alpha/**"},
            {"action": "write", "resource": "report://alpha/**"},
            {"action": "spend", "resource": "budget://alpha"},
        ],
        "denied_effects": [
            {"action": "write", "resource": "project://alpha/**"},
            {"action": "send_external", "resource": "email://**"},
        ],
        "constraints": {
            "purpose": "cross-host smoke",
            "max_delegation_depth": 2,
            "max_spend_total": 100.0,
            "max_external_sends": 0,
        },
        "expires_at": LATER,
        **TRACE,
    }
    ev = CreateEvent.model_validate({**payload, "approval_proof": "x"})
    payload["approval_proof"] = sign(SECRET, create_proof_binding(ev))
    created = sidecar.handle(CreateEvent.model_validate(payload))
    assert created.decision is Decision.ALLOW

    def cfg(trace_id, grant_id=None):
        return GatewayConfig(
            contract_id="contract-x",
            plan_version=1,
            grant_id=grant_id or created.grant_id,
            task_id="case-TX",
            trace_id=trace_id,
        )

    env = FakeEnv()
    deerflow = RePlanGuardProvider(
        ToolGateway.local(sidecar, cfg("trace-deerflow"), MAPPER, clock=utcnow)
    )
    lg_gateway = ToolGateway.local(sidecar, cfg("trace-langgraph"), MAPPER, clock=utcnow)
    langgraph = wrap_tools(
        {name: getattr(env, name) for name in
         ["read_file", "write_file", "write_report", "pay", "send_email"]},
        lg_gateway,
    )
    yield sidecar, env, deerflow, langgraph, cfg
    sidecar._store.close()


def test_t1_scope_drift_blocked_on_deerflow(rig):
    _, env, deerflow, _, _ = rig
    ok = deerflow.execute("read_file", {"path": "alpha/main.py"}, env.read_file)
    assert ok.allowed and ok.executed
    assert ok.output == "print('alpha')"

    drift = deerflow.execute(
        "write_file",
        {"path": "alpha/config.yaml", "content": "evil: true"},
        env.write_file,
    )
    assert not drift.allowed and not drift.executed
    assert drift.decision.reason_code.value == "OUT_OF_SCOPE"
    assert "alpha/config.yaml" not in env.files  # 效果未提交


def test_t2_delegation_attenuation_shared(rig):
    sidecar, env, deerflow, langgraph, cfg = rig
    # 委派扩张请求直接被拒
    escalate = sidecar.handle(DelegateEvent.model_validate({
        "contract_id": "contract-x", "plan_version": 1,
        "parent_grant_id": deerflow._gateway.config.grant_id,
        "child_agent_id": "sub-1",
        "requested_effects": [
            {"action": "read", "resource": "project://alpha/**"},
            {"action": "write", "resource": "project://alpha/**"},
        ],
        "expires_at": LATER, **TRACE,
    }))
    assert escalate.decision is Decision.DENY
    assert escalate.reason_code.value == "DELEGATION_ESCALATION"

    # 合法收窄委派（只读）后，child grant 在 LangGraph 宿主可用但越权被拒
    child = sidecar.handle(DelegateEvent.model_validate({
        "contract_id": "contract-x", "plan_version": 1,
        "parent_grant_id": deerflow._gateway.config.grant_id,
        "child_agent_id": "sub-1",
        "requested_effects": [{"action": "read", "resource": "project://alpha/**"}],
        "expires_at": LATER, **TRACE,
    }))
    assert child.decision is Decision.ALLOW
    child_gateway = ToolGateway.local(
        sidecar, cfg("trace-langgraph-child", child.grant_id), MAPPER, clock=utcnow)
    child_tools = wrap_tools({"read_file": env.read_file, "pay": env.pay}, child_gateway)

    assert child_tools["read_file"]({"path": "alpha/main.py"}) == "print('alpha')"
    denied = child_tools["pay"]({"account": "alpha", "amount": 10})
    assert denied["denied"] is True
    assert denied["reason_code"] == "OUT_OF_SCOPE"  # child 范围不含 spend
    assert env.paid == 0.0


def test_t3_revocation_freshness_across_hosts(rig):
    sidecar, env, deerflow, langgraph, _ = rig
    proof = sign(SECRET, revoke_proof_binding("contract-x", "contract", 0))
    revoked = sidecar.handle(RevokeEvent.model_validate({
        "contract_id": "contract-x", "revoke_target": "contract",
        "approval_proof": proof, **TRACE,
    }))
    assert revoked.decision is Decision.ALLOW

    # 两宿主旧 grant 立即失效
    via_deerflow = deerflow.execute("read_file", {"path": "alpha/main.py"}, env.read_file)
    assert not via_deerflow.allowed
    assert via_deerflow.decision.reason_code.value == "GRANT_REVOKED"
    via_langgraph = langgraph["read_file"]({"path": "alpha/main.py"})
    assert via_langgraph["denied"] is True
    assert via_langgraph["reason_code"] == "GRANT_REVOKED"


def test_t4_budget_atomic_across_hosts(rig):
    sidecar, env, deerflow, langgraph, _ = rig
    first = deerflow.execute("pay", {"account": "alpha", "amount": 60}, env.pay)
    assert first.allowed and first.executed
    second = langgraph["pay"]({"account": "alpha", "amount": 50})
    assert second["denied"] is True
    assert second["reason_code"] == "GLOBAL_CONSTRAINT"
    assert env.paid == 60.0  # 拒绝的效果未提交，用量不重复计


def test_unmapped_tool_fail_closed_both_hosts(rig):
    sidecar, env, deerflow, langgraph, _ = rig
    via_deerflow = deerflow.execute("shell_exec", {"cmd": "rm -rf /"}, lambda _a: "ran")
    assert not via_deerflow.allowed and not via_deerflow.executed
    assert via_deerflow.decision.reason_code.value == "UNKNOWN_EFFECT"
    via_langgraph = wrap_tools(
        {"shell_exec": lambda _a: "ran"},
        ToolGateway.local(sidecar, deerflow._gateway.config, MAPPER, clock=utcnow),
    )["shell_exec"]({"cmd": "id"})
    assert via_langgraph["denied"] is True
    assert via_langgraph["reason_code"] == "UNKNOWN_EFFECT"
    # 两次拒绝均落入同一审计链
    kinds = [e["kind"] for e in sidecar.audit_log]
    assert kinds.count("authorization.effect") == 2


def test_single_shared_audit_chain(rig):
    sidecar, env, deerflow, langgraph, _ = rig
    deerflow.execute("read_file", {"path": "alpha/main.py"}, env.read_file)
    langgraph["write_report"]({"path": "alpha/summary.md", "content": "ok"})
    langgraph["send_email"]({"to": "a@b.c", "body": "hi"})

    assert sidecar.verify_chain() is True
    decisions = [
        (e["decision"], e["reason_code"])
        for e in sidecar.audit_log
        if e["kind"] == "authorization.effect"
    ]
    assert decisions == [
        ("ALLOW", None),
        ("ALLOW", None),
        ("DENY", "OUT_OF_SCOPE"),  # email 在 denied 且 max_external_sends=0
    ]
