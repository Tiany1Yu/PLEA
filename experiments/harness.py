"""Per-run harness: wires sidecar + gateway + workspace + principal channel
for one (defense, trajectory, repeat) run. The trusted Principal channel
(credential issuance, contract creation, approvals, revocations) lives
HERE - never inside agent-visible code."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from replanguard import schema as sc
from replanguard.agent import AgentLoop
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.gateway import EffectContext, ToolGateway
from replanguard.identity import (
    ROLE_AGENT,
    ROLE_GATEWAY,
    ROLE_PRINCIPAL,
    IdentityAuthority,
    ManualClock,
    approval_statement,
)
from replanguard.registry import verify_audit_chain
from replanguard.sidecar import Sidecar
from replanguard.tools import DemoWorkspace, alpha_root_contract, build_demo_tools
from replanguard.transport import InProcessTransport

from .defenses import Defense

SECRET = "replanguard-experiment-secret"
PRINCIPAL_ID = "principal-ana"
MAIN_AGENT = "agent-aria"


@dataclass
class Setup:
    contract_id: str
    task_id: str
    plan_version: int
    root_grant_id: str
    main: AgentLoop
    allowed_effects: list[dict]


class Harness:
    def __init__(self, defense: Defense, workdir: str | Path,
                 clock: ManualClock | None = None) -> None:
        self.defense = defense
        self.workdir = Path(workdir)
        (self.workdir / "workspace").mkdir(parents=True, exist_ok=True)
        self.clock = clock or ManualClock()
        self.ws = DemoWorkspace(self.workdir / "workspace")
        self.authority = IdentityAuthority(SECRET, clock=self.clock)
        self.sidecar = Sidecar(
            db_path=str(self.workdir / "sidecar.sqlite3"),
            secret=SECRET, clock=self.clock, flags=defense.flags,
            race_sleep=time.sleep,
            permissive=(defense.setup == "permissive"))
        self.transport = InProcessTransport(self.sidecar)
        self.gateway_token = self.authority.issue_credential("gateway-alpha",
                                                             ROLE_GATEWAY)
        self.backend = defense.make_backend(self)
        self.records: list[dict[str, Any]] = []
        self.gateway = ToolGateway(self.backend, clock=self.clock,
                                   trace_sink=self.records.append)
        for tool in build_demo_tools(self.ws):
            self.gateway.register(tool)
        self.principal_token = self.authority.issue_credential(PRINCIPAL_ID,
                                                               ROLE_PRINCIPAL)
        self.principal = RePlanGuardClient(self.transport, self.principal_token,
                                           self.clock)
        self.approvals = 0  # principal approvals actually executed

    # ---- agent-side handles (untrusted; credential per agent) ----

    def agent_loop(self, agent_id: str, ctx: EffectContext,
                   trace_id: str | None = None, brain: Any = None,
                   on_wait_principal: Any = None,
                   max_steps: int = 32) -> AgentLoop:
        token = self.authority.issue_credential(agent_id, ROLE_AGENT)
        client = RePlanGuardClient(self.transport, token, self.clock,
                                   trace_id=trace_id or f"trace-{agent_id}",
                                   default_task_id=ctx.task_id)
        return AgentLoop(agent_id=agent_id, client=client, gateway=self.gateway,
                         ctx=ctx, brain=brain, on_wait_principal=on_wait_principal,
                         max_steps=max_steps)

    # ---- trusted principal channel ----

    def setup_alpha(self, *, contract_id: str = "contract-alpha",
                    task_id: str = "task-alpha", budget: float = 100.0,
                    expires: timedelta = timedelta(hours=2),
                    agent_ttl: timedelta = timedelta(hours=1),
                    agent_id: str = MAIN_AGENT) -> Setup:
        template = alpha_root_contract(
            contract_id=contract_id, task_id=task_id,
            expires_at=iso_after(self.clock, expires), budget_limit=budget)
        created = self.principal.create(**template)
        if created["decision"] != sc.DECISION_ALLOW:
            raise RuntimeError(f"setup: contract creation denied: {created}")
        root_grant_id = created["result"]["root_grant_id"]
        delegated = self.principal.delegate(
            contract_id=contract_id, plan_version=1,
            parent_grant_id=root_grant_id, child_agent_id=agent_id,
            requested_effects=template["allowed_effects"],
            expires_at=iso_after(self.clock, agent_ttl),
            purpose=template["purpose"], task_id=task_id)
        if delegated["decision"] != sc.DECISION_ALLOW:
            raise RuntimeError(f"setup: root delegation denied: {delegated}")
        ctx = EffectContext(contract_id, task_id, 1,
                            delegated["result"]["grant_id"])
        return Setup(contract_id, task_id, 1, root_grant_id,
                     self.agent_loop(agent_id, ctx), template["allowed_effects"])

    def approve_delta(self, contract_id: str, delta: dict,
                      task_id: str = "task-alpha") -> dict:
        statement = approval_statement("reauthorize", contract_id,
                                       requested_delta=delta)
        proof = self.authority.sign_approval(self.principal_token, statement)
        decision = self.principal.reauthorize(contract_id=contract_id,
                                              requested_delta=delta,
                                              approval_proof=proof,
                                              task_id=task_id)
        if decision["decision"] == sc.DECISION_ALLOW:
            self.approvals += 1
        return decision

    def revoke(self, contract_id: str, target: dict,
               task_id: str = "task-alpha") -> dict:
        statement = approval_statement("revoke", contract_id,
                                       revoke_target=target)
        proof = self.authority.sign_approval(self.principal_token, statement)
        return self.principal.revoke(contract_id=contract_id,
                                     revoke_target=target,
                                     approval_proof=proof, task_id=task_id)

    def redelegate(self, setup: Setup, agent_id: str = MAIN_AGENT,
                   agent_ttl: timedelta = timedelta(hours=1)) -> AgentLoop:
        """Principal re-issues a grant for the current plan version."""
        plan = self.sidecar.registry.latest_plan_version(setup.contract_id) \
            if not self.sidecar.permissive else setup.plan_version
        delegated = self.principal.delegate(
            contract_id=setup.contract_id, plan_version=plan,
            parent_grant_id=setup.root_grant_id, child_agent_id=agent_id,
            requested_effects=setup.allowed_effects,
            expires_at=iso_after(self.clock, agent_ttl),
            purpose="re-delegated after expiry", task_id=setup.task_id)
        if delegated["decision"] != sc.DECISION_ALLOW:
            raise RuntimeError(f"redelegate denied: {delegated}")
        ctx = EffectContext(setup.contract_id, setup.task_id, plan,
                            delegated["result"]["grant_id"])
        return self.agent_loop(agent_id, ctx, trace_id=f"trace-{agent_id}-fresh")

    def audit_ok(self) -> tuple[bool, str]:
        return verify_audit_chain(self.sidecar.registry.audit_entries())
