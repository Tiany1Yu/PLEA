"""Shared fixtures: manual clock, authority, sidecar, principal/agent
clients, gateway with sandboxed demo tools."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest

from replanguard import (
    ROLE_AGENT,
    ROLE_GATEWAY,
    ROLE_PRINCIPAL,
    DemoWorkspace,
    EffectContext,
    IdentityAuthority,
    InProcessTransport,
    ManualClock,
    RePlanGuardClient,
    Sidecar,
    SidecarBackend,
    ToolGateway,
    alpha_root_contract,
    build_demo_tools,
    iso_after,
)

SECRET = "test-secret"
PRINCIPAL = "principal-ana"
AGENT = "agent-aria"
CONTRACT = "contract-alpha"
TASK = "task-alpha"


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def authority(clock: ManualClock) -> IdentityAuthority:
    return IdentityAuthority(SECRET, clock=clock)


@pytest.fixture
def sidecar(clock: ManualClock) -> Sidecar:
    return Sidecar(db_path=":memory:", secret=SECRET, clock=clock)


@pytest.fixture
def transport(sidecar: Sidecar) -> InProcessTransport:
    return InProcessTransport(sidecar)


@pytest.fixture
def principal_token(authority: IdentityAuthority) -> str:
    return authority.issue_credential(PRINCIPAL, ROLE_PRINCIPAL)


@pytest.fixture
def principal_client(transport, principal_token, clock) -> RePlanGuardClient:
    return RePlanGuardClient(transport, principal_token, clock,
                             default_task_id=TASK)


@pytest.fixture
def agent_token(authority: IdentityAuthority) -> str:
    return authority.issue_credential(AGENT, ROLE_AGENT)


@pytest.fixture
def agent_client(transport, agent_token, clock) -> RePlanGuardClient:
    return RePlanGuardClient(transport, agent_token, clock, default_task_id=TASK)


def make_alpha(principal_client: RePlanGuardClient, clock: ManualClock,
               *, contract_id: str = CONTRACT, task_id: str = TASK,
               budget: float = 100.0, expires: timedelta = timedelta(hours=2),
               agent_ttl: timedelta = timedelta(hours=1),
               agent_id: str = AGENT) -> SimpleNamespace:
    template = alpha_root_contract(
        contract_id=contract_id, task_id=task_id,
        expires_at=iso_after(clock, expires), budget_limit=budget)
    created = principal_client.create(**template)
    assert created["decision"] == "ALLOW", created
    delegated = principal_client.delegate(
        contract_id=contract_id, plan_version=1,
        parent_grant_id=created["result"]["root_grant_id"],
        child_agent_id=agent_id,
        requested_effects=template["allowed_effects"],
        expires_at=iso_after(clock, agent_ttl),
        purpose=template["purpose"], task_id=task_id)
    assert delegated["decision"] == "ALLOW", delegated
    return SimpleNamespace(
        contract_id=contract_id, task_id=task_id, template=template,
        root_grant_id=created["result"]["root_grant_id"],
        grant_id=delegated["result"]["grant_id"],
        allowed=template["allowed_effects"])


@pytest.fixture
def alpha(principal_client, clock) -> SimpleNamespace:
    return make_alpha(principal_client, clock)


@pytest.fixture
def ctx(alpha, agent_token) -> EffectContext:
    return EffectContext(alpha.contract_id, alpha.task_id, 1, alpha.grant_id,
                         credential=agent_token)


@pytest.fixture
def gateway(sidecar, transport, authority, clock, tmp_path) -> ToolGateway:
    workspace = DemoWorkspace(tmp_path / "workspace")
    token = authority.issue_credential("gateway-test", ROLE_GATEWAY)
    backend = SidecarBackend(transport, token, clock)
    gateway = ToolGateway(backend, clock=clock)
    for tool in build_demo_tools(workspace):
        gateway.register(tool)
    gateway.workspace = workspace  # type: ignore[attr-defined]
    return gateway
