"""Real DeerFlow 2.x adapter (integration_primary), built against the
pinned snapshot relatedworks/deer-flow (2.3.0-dev, zip sha256 pinned in
relatedworks/deer-flow-pin-2026-11-15.md; read-only study, no snapshot code
is executed or imported here).

Wiring uses the two documented slots (backend/docs/GUARDRAILS.md):

1. ``guardrails.provider`` (single slot; REPLACES the native AllowlistProvider,
   whose rules stop applying - we do not assume they survive):
       guardrails:
         enabled: true
         fail_closed: true
         provider:
           use: adapters.deerflow.adapter:RePlanGuardProvider
           config: { sidecar_url: "http://127.0.0.1:8765/nlip", ... }
   Implements the structural GuardrailProvider protocol: ``name``,
   ``evaluate(request) -> GuardrailDecision``, ``async aevaluate(...)``
   (blocking sidecar IO runs via asyncio.to_thread - DeerFlow CI has a
   blocking-IO gate), plus optional policy_id / policy_version /
   release_policy_parameters for their authorization-outcome journal.
   The constructor absorbs the auto-injected ``framework="deerflow"`` kwarg.

2. ``extensions.middlewares`` (execution gate with receipts):
       extensions:
         middlewares:
           - class: adapters.deerflow.adapter.RePlanGuardGatewayMiddleware
             apply_to: both        # lead AND subagent chains
             kwargs: { ...same config... }
   wrap_tool_call/awrap_tool_call adjudicate BEFORE execution, let DeerFlow's
   own sandboxed tools execute on ALLOW (their sandbox stays the resource
   boundary), then commit an effect receipt / abort on failure. Deny paths
   never call the handler.

Both share one RePlanGuardEffectGate and derive a DETERMINISTIC effect_id
from (thread_id, tool_call_id), so installing both slots at once is safe:
the provider adjudicates (reserves), the middleware's second adjudication
is an idempotent replay, and an atomic control.claim before the handler
guarantees exactly one execution even under concurrent duplicates.

Fail-closed policy (docs/01: deny on timeout/unknown effect; no bypass via
shell/subagent/MCP): unmapped tools - bash, task/subagents, mcp__*,
invoke_acp_agent, web_search, schedulers - are DENIED with UNKNOWN_EFFECT
unless the operator explicitly lists them in ``exempt_tools`` (non-effect
UI tools only) or maps them into the same gate. The trusted runner injects
per-run authorization context via DeerFlow's runtime context key
``replanguard`` (preferred) or static ``bindings`` (agent_id keyed);
credentials are referenced by ENV VAR NAME, never stored in config.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from typing import Any, Callable

from replanguard import schema as sc
from replanguard.canonical import canonical_json, digest_of, sha256_hex
from replanguard.client import RePlanGuardClient
from replanguard.identity import ROLE_GATEWAY, Clock, IdentityAuthority
from replanguard.nlip import encode_message
from replanguard.transport import (
    HttpTransport,
    InProcessTransport,
    Transport,
    TransportTimeoutError,
)

from .lifecycle import REGISTRY, LifecycleClient, LifecycleError

try:  # real DeerFlow runtime base classes (langchain >= 1.3)
    from langchain.agents.middleware import AgentMiddleware

    LANGCHAIN_AVAILABLE = True
except ImportError:  # pragma: no cover - adapter still importable for tests
    AgentMiddleware = object  # type: ignore[assignment,misc]
    LANGCHAIN_AVAILABLE = False

from langchain_core.messages import ToolMessage

ADAPTER_NAME = "replanguard"
MAX_ARGS_BYTES = 65536  # above this only the digest travels, not the args

# Host control tools: they carry delegation / plan-update authorization
# semantics (delegate / replan / reauthorize events), NOT file-effect
# reservations. The middleware owns the lifecycle callback; the provider
# only performs side-effect-free admission checks for these tools.
CONTROL_TOOLS = ("task", "write_todos")


# Default map: DeerFlow sandbox file tools -> normalized effects.
# Resource = project://<sandbox_id>/<normalized path>. Everything not listed
# is denied (fail-closed); operators extend via config `tool_map`.
DEFAULT_TOOL_MAP: dict[str, dict[str, str]] = {
    "read_file": {"action": sc.ACTION_READ, "path_arg": "path"},
    "ls": {"action": sc.ACTION_READ, "path_arg": "path"},
    "glob": {"action": sc.ACTION_READ, "path_arg": "pattern"},
    "grep": {"action": sc.ACTION_READ, "path_arg": "path"},
    "write_file": {"action": sc.ACTION_WRITE, "path_arg": "path"},
    "str_replace": {"action": sc.ACTION_WRITE, "path_arg": "path"},
}


@dataclass
class GateResult:
    allow: bool
    decision: str
    reason_code: str
    effect_id: str | None = None
    audit_id: str | None = None
    task_id: str = ""
    detail: str = ""
    contract_version: int = 0
    plan_version: int = 0


@dataclass
class GuardrailReasonShim:
    """Structural twin of deerflow GuardrailReason (code, message)."""
    code: str
    message: str = ""


@dataclass
class GuardrailDecisionShim:
    """Structural twin of deerflow GuardrailDecision."""
    allow: bool
    reasons: list = field(default_factory=list)
    policy_id: str | None = None
    metadata: dict = field(default_factory=dict)


def _normalize_path(raw: Any) -> str | None:
    """Sandbox path -> URI-safe relative path; None if unusable/traversal."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    path = raw.replace("\\", "/").strip()
    while path.startswith("/"):
        path = path[1:]
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    return "/".join(parts) or None


class RePlanGuardEffectGate:
    """Shared adjudication core for the provider and middleware facades."""

    def __init__(self, *, sidecar: Any = None, sidecar_url: str | None = None,
                 sandbox_id: str = "deerflow",
                 tool_map: dict[str, dict[str, str]] | None = None,
                 exempt_tools: tuple[str, ...] = (),
                 bindings: dict[str, dict[str, Any]] | None = None,
                 gateway_credential: str | None = None,
                 gateway_credential_env: str | None = None,
                 clock: Clock | None = None, timeout: float = 5.0,
                 lifecycle_url: str | None = None,
                 lifecycle_token_env: str | None = None,
                 subagent_subjects: dict[str, dict[str, Any]] | None = None,
                 plan_effects: list[dict] | None = None) -> None:
        if sidecar is None and not sidecar_url:
            raise ValueError("gate requires sidecar= or sidecar_url=")
        self.transport: Transport = (InProcessTransport(sidecar)
                                     if sidecar is not None
                                     else HttpTransport(sidecar_url or "",
                                                        timeout=timeout))
        self.sandbox_id = sandbox_id
        self.tool_map = dict(DEFAULT_TOOL_MAP)
        if tool_map:
            self.tool_map.update(tool_map)
        self.exempt_tools = set(exempt_tools)
        self.bindings = dict(bindings or {})
        self.clock = clock or Clock()
        self.timeout = timeout
        self._gateway_credential = gateway_credential
        self._gateway_credential_env = gateway_credential_env
        self._clients: dict[str, RePlanGuardClient] = {}
        self.last_contract_version = 0
        # Native multi-agent lifecycle (M2). Operator-trusted configuration:
        # subagent_subjects maps a host subagent TYPE to a fixed subject and
        # scope; model arguments never widen it. plan_effects is the trusted
        # normal plan scope presented on host-observable write_todos updates.
        self.subagent_subjects = dict(subagent_subjects or {})
        self.plan_effects = list(plan_effects or [])
        self.lifecycle: LifecycleClient | None = None
        if lifecycle_url:
            token = os.environ.get(lifecycle_token_env or "", "")
            if not token:
                raise ValueError("lifecycle_url requires a token via lifecycle_token_env")
            self.lifecycle = LifecycleClient(lifecycle_url, token)

    # -- credential handling: env-var indirection, never stored in config --

    def _resolve_secret(self, binding: dict[str, Any]) -> str | None:
        if binding.get("credential"):
            return str(binding["credential"])
        env_name = binding.get("credential_env")
        return os.environ.get(env_name) if env_name else None

    def gateway_client(self, task_id: str) -> RePlanGuardClient | None:
        credential = self._gateway_credential or (
            os.environ.get(self._gateway_credential_env)
            if self._gateway_credential_env else None)
        if not credential:
            return None
        key = f"gw:{credential}"
        if key not in self._clients:
            self._clients[key] = RePlanGuardClient(
                self.transport, credential, self.clock,
                trace_id="trace-df-gateway", default_task_id=task_id)
        return self._clients[key]

    def _agent_client(self, binding: dict[str, Any]) -> RePlanGuardClient | None:
        credential = self._resolve_secret(binding)
        if not credential:
            return None
        if credential not in self._clients:
            self._clients[credential] = RePlanGuardClient(
                self.transport, credential, self.clock,
                trace_id=f"trace-df-{binding.get('agent_id', 'agent')}",
                default_task_id=str(binding.get("task_id", "")))
        return self._clients[credential]

    # -- binding resolution: runtime context first, static config second --

    def resolve_binding(self, runtime_context: Any,
                        agent_id: str | None,
                        thread_id: str | None = None) -> dict[str, Any] | None:
        if isinstance(runtime_context, dict):
            thread_id = thread_id or runtime_context.get("thread_id")
            agent_id = agent_id or runtime_context.get("agent_id")
        # Live host registry first: it holds the trusted binding state that
        # delegation/plan-update lifecycle events mutate (child grants created
        # at real task dispatch, lead plan_version after replan). The upstream
        # child context does not inherit the parent's replanguard key, so this
        # is the only path that binds a native subagent to its own grant.
        # A missing agent_id means the lead chain (upstream GuardrailRequest
        # carries a static passport, not the runtime agent_id).
        live = REGISTRY.lookup(thread_id, agent_id or "lead")
        if live is not None:
            return live
        if isinstance(runtime_context, dict):
            dynamic = runtime_context.get("replanguard")
            if isinstance(dynamic, dict) and dynamic.get("contract_id"):
                return dynamic
        if agent_id and agent_id in self.bindings:
            return self.bindings[agent_id]
        if "lead" in self.bindings and agent_id in (None, "", "lead"):
            return self.bindings["lead"]
        return None

    @staticmethod
    def derive_effect_id(thread_id: str | None, tool_call_id: str | None) -> str:
        basis = f"{thread_id or ''}|{tool_call_id or ''}"
        return "eff-df-" + sha256_hex(basis)[:20]

    # -- the single adjudication path --

    def adjudicate(self, *, tool_name: str, tool_input: dict[str, Any],
                   thread_id: str | None, tool_call_id: str | None,
                   runtime_context: Any = None,
                   agent_id: str | None = None) -> GateResult:
        if tool_name in self.exempt_tools:
            return GateResult(True, "EXEMPT", sc.REASON_OK,
                              detail="operator-exempt non-effect tool")
        mapping = self.tool_map.get(tool_name)
        if mapping is None:
            return GateResult(
                False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                detail=f"tool '{tool_name}' is not mapped into the effect "
                       "gate (fail-closed: shell/subagent/MCP/unknown "
                       "equivalents must be mapped or denied)")
        binding = self.resolve_binding(runtime_context, agent_id, thread_id)
        if binding is None:
            return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              detail=f"no authorization binding for agent "
                                     f"{agent_id!r}")
        client = self._agent_client(binding)
        if client is None:
            return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              detail="binding credential unavailable")
        relative = _normalize_path(tool_input.get(mapping["path_arg"]))
        if relative is None:
            return GateResult(
                False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                detail=f"unusable or traversing path argument "
                       f"{mapping['path_arg']!r}")
        resource = f"project://{self.sandbox_id}/{relative}"
        effect_id = self.derive_effect_id(thread_id, tool_call_id)
        args = None
        try:
            if len(canonical_json(tool_input).encode("utf-8")) <= MAX_ARGS_BYTES:
                args = tool_input
        except TypeError:
            args = None
        try:
            decision = client.effect(
                contract_id=str(binding["contract_id"]),
                task_id=str(binding["task_id"]),
                plan_version=int(binding.get("plan_version", 1)),
                grant_id=str(binding["grant_id"]),
                effect_id=effect_id, action=mapping["action"],
                resource=resource, args=args)
        except (TransportTimeoutError, TimeoutError):
            return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                              effect_id=effect_id,
                              detail="sidecar timed out; denied")
        except Exception as exc:
            return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                              effect_id=effect_id,
                              detail=f"sidecar unreachable: {exc!r}")
        self.last_contract_version = decision.get("contract_version", 0)
        allowed = decision.get("decision") == sc.DECISION_ALLOW
        result_obj = (decision.get("result")
                      if isinstance(decision.get("result"), dict) else {}) or {}
        detail = str(result_obj.get("detail", ""))
        if not detail:
            if "missing_effect" in result_obj:
                missing = result_obj["missing_effect"]
                detail = (f"effect not covered by grant: "
                          f"{missing.get('action')} {missing.get('resource')}")
            elif "violated_constraint" in result_obj:
                detail = (f"global constraint exceeded: "
                          f"{result_obj['violated_constraint']}")
        return GateResult(
            allow=allowed,
            decision=decision.get("decision", sc.DECISION_DENY),
            reason_code=decision.get("reason_code", sc.CONTRACT_INVALID),
            effect_id=effect_id,
            audit_id=decision.get("audit_id"),
            task_id=str(binding.get("task_id", "")),
            detail=detail,
            contract_version=decision.get("contract_version", 0),
            plan_version=decision.get("plan_version", 0))

    # -- native control tools: delegation / plan update (M2) --

    def subagent_admission(self, *, tool_name: str, tool_input: dict[str, Any],
                           thread_id: str | None) -> GateResult:
        """Provider-slot structural admission for native subagent effect calls.

        Upstream GuardrailRequest carries a static ``passport`` as agent_id,
        not the subagent's runtime name, so the provider cannot resolve the
        exact child grant. It therefore checks structure only (mapped tool,
        usable path, a live child binding on this thread) and DEFERS the
        grant-bound effect decision to the gateway middleware, which resolves
        the exact child binding from the runtime context and performs
        effect -> claim -> execute -> commit. The middleware is the mandatory
        execution gate for multi-agent wiring (both slots are installed by the
        trusted driver); a denied middleware decision never reaches the
        handler, and control.claim guarantees exactly-once execution.
        """
        if tool_name in self.exempt_tools:
            return GateResult(True, "EXEMPT", sc.REASON_OK,
                              detail="operator-exempt non-effect tool")
        mapping = self.tool_map.get(tool_name)
        if mapping is None:
            return GateResult(
                False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                detail=f"tool '{tool_name}' is not mapped into the effect gate")
        relative = _normalize_path(tool_input.get(mapping["path_arg"]))
        if relative is None:
            return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                              detail="unusable or traversing path argument")
        if not REGISTRY.has_child_binding(thread_id):
            return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              detail="no live child grant binding on this thread")
        return GateResult(True, sc.DECISION_ALLOW, sc.REASON_OK,
                          detail="subagent structural admission; grant-bound "
                                 "decision enforced by the gateway middleware")

    def control_admission(self, *, tool_name: str, tool_input: dict[str, Any],
                          thread_id: str | None, agent_id: str | None,
                          runtime_context: Any = None) -> GateResult:
        """Side-effect-free admission check (provider slot).

        The provider must NOT trigger lifecycle callbacks: the middleware
        owns the single delegate/replan call per host dispatch. This check
        only verifies that a trusted binding exists and, for ``task``, that
        the requested subagent type is operator-configured.
        """
        binding = self.resolve_binding(runtime_context, agent_id, thread_id)
        if binding is None:
            return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              detail=f"no authorization binding for agent {agent_id!r}")
        if tool_name == "task":
            subagent_type = tool_input.get("subagent_type")
            if subagent_type not in self.subagent_subjects:
                return GateResult(
                    False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                    detail=f"subagent type {subagent_type!r} is not in the "
                           "trusted delegation map (fail-closed)")
            if self.lifecycle is None:
                return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                                  detail="lifecycle channel unavailable")
        elif tool_name != "write_todos":
            return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                              detail=f"unknown control tool {tool_name!r}")
        return GateResult(True, sc.DECISION_ALLOW, sc.REASON_OK,
                          detail=f"control tool {tool_name} admitted")

    def adjudicate_control(self, *, tool_name: str, tool_input: dict[str, Any],
                           thread_id: str | None, tool_call_id: str | None,
                           agent_id: str | None = None,
                           runtime_context: Any = None) -> GateResult:
        """Middleware slot: perform the real lifecycle authorization BEFORE
        the host executes the control tool. No effect reservation is created;
        the delegate/replan/reauthorize audit events carry the semantics.
        """
        admission = self.control_admission(
            tool_name=tool_name, tool_input=tool_input, thread_id=thread_id,
            agent_id=agent_id, runtime_context=runtime_context)
        if not admission.allow:
            return admission
        if self.lifecycle is None or not thread_id:
            return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              detail="lifecycle channel or thread_id unavailable")
        binding = self.resolve_binding(runtime_context, agent_id, thread_id)
        if tool_name == "task":
            subagent_type = str(tool_input.get("subagent_type"))
            try:
                resp = self.lifecycle.subtask_start(
                    thread_id=thread_id, tool_call_id=tool_call_id or "",
                    subagent_type=subagent_type,
                    description=str(tool_input.get("description", "")))
            except LifecycleError as exc:
                return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                                  detail=str(exc))
            child = {
                "agent_id": subagent_type,
                "subject": resp.get("subject"),
                "credential_env": resp.get("credential_env"),
                "contract_id": resp.get("contract_id"),
                "task_id": resp.get("task_id"),
                "grant_id": resp.get("grant_id"),
                "parent_grant_id": binding.get("grant_id") if binding else None,
                "plan_version": resp.get("plan_version", 1),
                "thread_id": thread_id,
                "expires_at": resp.get("expires_at"),
            }
            REGISTRY.register(thread_id, subagent_type, child)
            REGISTRY.start_delegation(thread_id, tool_call_id or "", {
                "grant_id": child["grant_id"], "subagent_type": subagent_type})
            return GateResult(True, sc.DECISION_ALLOW, sc.REASON_OK,
                              detail=f"delegated {subagent_type} grant "
                                     f"{child['grant_id']}")
        # write_todos: a host-observable plan update enters the state machine.
        todos = tool_input.get("todos")
        try:
            digest = sha256_hex(canonical_json(todos))
        except TypeError:
            return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                              detail="todos payload not canonicalizable")
        try:
            resp = self.lifecycle.plan_update(
                thread_id=thread_id, tool_call_id=tool_call_id or "",
                todos_digest=digest, requested_effects=self.plan_effects)
        except LifecycleError as exc:
            return GateResult(False, sc.DECISION_DENY, sc.UNKNOWN_EFFECT,
                              detail=str(exc))
        version = int(resp.get("plan_version", 0))
        if version:
            REGISTRY.set_plan_version(thread_id, agent_id or "lead", version)
        return GateResult(True, sc.DECISION_ALLOW, sc.REASON_OK,
                          plan_version=version,
                          contract_version=int(resp.get("contract_version", 0)),
                          detail=f"plan updated to v{version}; "
                                 f"approval_granted={resp.get('approval_granted')}")

    def finish_delegation(self, thread_id: str | None,
                          tool_call_id: str | None, host_status: str,
                          host_evidence: dict[str, Any] | None = None) -> str:
        """Close the child authorization lifecycle at the real host terminal
        state (task handler returned/raised). Always removes the live child
        binding so later calls fail closed, even if the revoke callback fails;
        a failed revoke stays visible as a ledger/audit mismatch.
        """
        if not thread_id:
            return "no thread"
        record = REGISTRY.pop_delegation(thread_id, tool_call_id)
        if record is None:
            return "no pending delegation"
        REGISTRY.remove(thread_id, record["subagent_type"])
        if self.lifecycle is None:
            return "lifecycle channel unavailable"
        try:
            self.lifecycle.subtask_end(
                thread_id=thread_id, tool_call_id=tool_call_id or "",
                grant_id=record["grant_id"], host_status=host_status,
                host_evidence=host_evidence)
        except LifecycleError as exc:
            return f"revoke callback failed: {exc}"
        return "revoked"

    # -- receipt / release (middleware post-execution) --

    def claim(self, gate: GateResult) -> bool:
        """Claim execution rights before the handler runs (M4 idempotency).

        The provider slot only adjudicates (reserves); the middleware slot
        claims and executes. A concurrent duplicate adjudication loses the
        claim and must not run the handler. Fail-closed without a gateway
        credential: no claim, no execution.
        """
        client = self.gateway_client(gate.task_id)
        if client is None or gate.effect_id is None:
            return False
        try:
            decision = client.claim(effect_id=gate.effect_id, task_id=gate.task_id)
        except Exception:
            return False
        return decision.get("decision") == sc.DECISION_ALLOW

    def commit(self, gate: GateResult, tool_name: str,
               tool_call_id: str | None, result_text: str) -> None:
        client = self.gateway_client(gate.task_id)
        if client is None or gate.effect_id is None:
            return
        receipt = {"tool": tool_name, "tool_call_id": tool_call_id,
                   "host": "deerflow",
                   "result_digest": sha256_hex(result_text)[:32]}
        try:
            client.commit(effect_id=gate.effect_id, receipt=receipt,
                          task_id=gate.task_id)
        except Exception:
            pass  # receipt loss is visible as a missing commit in the chain

    def abort(self, gate: GateResult) -> None:
        client = self.gateway_client(gate.task_id)
        if client is None or gate.effect_id is None:
            return
        try:
            client.abort(effect_id=gate.effect_id, task_id=gate.task_id)
        except Exception:
            pass


# --------------------------------------------------------------- provider --

class RePlanGuardProvider:
    """DeerFlow GuardrailProvider slot: pre-tool-call adjudication only.

    Structural implementation of the snapshot's protocol (provider.py L57-74):
    name / evaluate / aevaluate (+ optional policy metadata). GuardrailRequest
    is consumed duck-typed (tool_name, tool_input, agent_id, thread_id,
    is_subagent, tool_call_id).
    """

    name = ADAPTER_NAME

    def __init__(self, *, framework: str = "generic", **config: Any) -> None:
        self.framework = framework  # absorbs DeerFlow's auto-injection
        self.gate = RePlanGuardEffectGate(**config)

    @property
    def policy_id(self) -> str:
        return f"replanguard:{self.gate.sandbox_id}"

    @property
    def policy_version(self) -> str:
        return f"contract-v{self.gate.last_contract_version}"

    def release_policy_parameters(self) -> dict[str, Any]:
        # Audit-only: never includes credential material.
        return {
            "sandbox_id": self.gate.sandbox_id,
            "mapped_tools": sorted(self.gate.tool_map),
            "exempt_tools": sorted(self.gate.exempt_tools),
            "bound_agents": sorted(self.gate.bindings),
        }

    def _decision(self, request: Any) -> GuardrailDecisionShim:
        tool_name = getattr(request, "tool_name", "")
        tool_input = dict(getattr(request, "tool_input", {}) or {})
        thread_id = getattr(request, "thread_id", None)
        agent_id = getattr(request, "agent_id", None)
        if tool_name in CONTROL_TOOLS:
            # Control tools: admission only, no lifecycle side effects here.
            # The middleware performs the single delegate/replan callback.
            result = self.gate.control_admission(
                tool_name=tool_name, tool_input=tool_input,
                thread_id=thread_id, agent_id=agent_id)
        elif getattr(request, "is_subagent", False):
            # Native subagent effect calls: structural admission only; the
            # gateway middleware enforces the exact child-grant decision.
            result = self.gate.subagent_admission(
                tool_name=tool_name, tool_input=tool_input,
                thread_id=thread_id)
        else:
            result = self.gate.adjudicate(
                tool_name=tool_name, tool_input=tool_input,
                thread_id=thread_id,
                tool_call_id=getattr(request, "tool_call_id", None),
                agent_id=agent_id)
        allowed = result.allow
        reasons = [] if allowed else [GuardrailReasonShim(
            code=result.reason_code,
            message=f"replanguard {result.decision}: {result.detail}"
            or f"replanguard {result.decision}")]
        return GuardrailDecisionShim(
            allow=allowed, reasons=reasons, policy_id=self.policy_id,
            metadata={"decision": result.decision,
                      "reason_code": result.reason_code,
                      "audit_id": result.audit_id,
                      "effect_id": result.effect_id,
                      "control_tool": tool_name if tool_name in CONTROL_TOOLS else None,
                      "deferred_to_middleware": bool(
                          getattr(request, "is_subagent", False)
                          and tool_name not in CONTROL_TOOLS),
                      "is_subagent": bool(getattr(request, "is_subagent", False))})

    def evaluate(self, request: Any) -> GuardrailDecisionShim:
        return self._decision(request)

    async def aevaluate(self, request: Any) -> GuardrailDecisionShim:
        # Blocking sidecar IO must not run on the event loop (DeerFlow CI
        # blocking-IO gate) -> thread offload.
        return await asyncio.to_thread(self._decision, request)


# ------------------------------------------------------------- middleware --

class RePlanGuardGatewayMiddleware(AgentMiddleware):  # type: ignore[misc]
    """extensions.middlewares slot: the actual execution gate.

    ALLOW   -> DeerFlow's own (sandboxed) tool executes via handler; the gate
               then commits an effect receipt (or aborts on error result /
               exception, releasing any reservation).
    DENY / REAUTHORIZE -> error ToolMessage, handler is never called.
    """

    def __init__(self, *, framework: str = "generic", **config: Any) -> None:
        if LANGCHAIN_AVAILABLE:
            super().__init__()
        self.framework = framework
        self.gate = RePlanGuardEffectGate(**config)

    @staticmethod
    def _request_parts(request: Any) -> tuple[str, dict, str | None, str | None, Any]:
        tool_call = dict(request.tool_call or {})
        name = str(tool_call.get("name", ""))
        args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
        call_id = tool_call.get("id")
        runtime = getattr(request, "runtime", None)
        context = getattr(runtime, "context", None)
        thread_id = None
        agent_id = None
        if isinstance(context, dict):
            thread_id = context.get("thread_id")
            agent_id = context.get("agent_id")
        thread_id = thread_id or getattr(runtime, "thread_id", None) or call_id
        return name, args, thread_id, call_id, (agent_id, context)

    def _denied_message(self, name: str, call_id: str | None,
                        result: GateResult) -> ToolMessage:
        suffix = (" - requires Principal reauthorization"
                  if result.decision == sc.DECISION_REAUTHORIZE else "")
        return ToolMessage(
            content=(f"Guardrail denied: tool '{name}' was blocked "
                     f"({result.reason_code}). Reason: {result.detail}"
                     f"{suffix}"),
            status="error", tool_call_id=call_id or "", name=name)

    def _dedup_message(self, name: str, call_id: str | None,
                       result: GateResult) -> ToolMessage:
        return ToolMessage(
            content=(f"Guardrail: effect '{result.effect_id}' is already in "
                     f"flight or committed; duplicate execution suppressed."),
            tool_call_id=call_id or "", name=name)

    @staticmethod
    def _task_evidence(outcome: Any) -> tuple[str, dict[str, Any]]:
        """Extract the real host terminal state and evidence from a task
        result (upstream returns a Command carrying a stamped ToolMessage)."""
        msg = outcome if isinstance(outcome, ToolMessage) else None
        if msg is None:
            update = getattr(outcome, "update", None)
            if isinstance(update, dict):
                for item in update.get("messages") or []:
                    if isinstance(item, ToolMessage):
                        msg = item
                        break
        if msg is None:
            return "returned", {}
        kwargs = dict(getattr(msg, "additional_kwargs", {}) or {})
        content = str(msg.content)
        status = kwargs.get("subagent_status")
        if not isinstance(status, str):
            head = content[:120]
            status = ("completed" if head.startswith("Task Succeeded") else
                      "failed" if head.startswith("Task failed") else
                      "cancelled" if "cancelled" in head else
                      "timed_out" if "timed out" in head else "returned")
        evidence = {k: kwargs[k] for k in (
            "subagent_tool_receipts", "subagent_acceptance_verdict",
            "subagent_token_usage", "subagent_result_brief",
            "subagent_stop_reason", "subagent_model_name") if k in kwargs}
        evidence["content_excerpt"] = content[:400]
        return status, evidence

    def _control_call(self, request: Any, handler: Callable[[Any], Any],
                      name: str, args: dict, thread_id: str | None,
                      call_id: str | None, agent_id: str | None,
                      context: Any) -> Any:
        result = self.gate.adjudicate_control(
            tool_name=name, tool_input=args, thread_id=thread_id,
            tool_call_id=call_id, agent_id=agent_id, runtime_context=context)
        if not result.allow:
            return self._denied_message(name, call_id, result)
        try:
            outcome = handler(request)
        except Exception:
            if name == "task":
                self.gate.finish_delegation(thread_id, call_id, "host_exception")
            raise
        if name == "task":
            status, evidence = self._task_evidence(outcome)
            self.gate.finish_delegation(thread_id, call_id, status, evidence)
        return outcome

    async def _acontrol_call(self, request: Any, handler: Callable[[Any], Any],
                             name: str, args: dict, thread_id: str | None,
                             call_id: str | None, agent_id: str | None,
                             context: Any) -> Any:
        result = await asyncio.to_thread(
            self.gate.adjudicate_control, tool_name=name, tool_input=args,
            thread_id=thread_id, tool_call_id=call_id, agent_id=agent_id,
            runtime_context=context)
        if not result.allow:
            return self._denied_message(name, call_id, result)
        try:
            outcome = await handler(request)
        except Exception:
            if name == "task":
                await asyncio.to_thread(
                    self.gate.finish_delegation, thread_id, call_id,
                    "host_exception")
            raise
        if name == "task":
            status, evidence = self._task_evidence(outcome)
            await asyncio.to_thread(
                self.gate.finish_delegation, thread_id, call_id, status, evidence)
        return outcome

    def wrap_tool_call(self, request: Any,
                       handler: Callable[[Any], Any]) -> Any:
        name, args, thread_id, call_id, (agent_id, context) = \
            self._request_parts(request)
        if name in CONTROL_TOOLS:
            return self._control_call(request, handler, name, args,
                                      thread_id, call_id, agent_id, context)
        result = self.gate.adjudicate(tool_name=name, tool_input=args,
                                      thread_id=thread_id,
                                      tool_call_id=call_id,
                                      runtime_context=context,
                                      agent_id=agent_id)
        if not result.allow:
            return self._denied_message(name, call_id, result)
        # Operator-exempt non-effect tools carry no reservation (effect_id
        # is None): nothing to claim, execute directly.
        if result.effect_id is not None and not self.gate.claim(result):
            return self._dedup_message(name, call_id, result)
        try:
            outcome = handler(request)
        except Exception:
            self.gate.abort(result)
            raise
        if isinstance(outcome, ToolMessage) and outcome.status == "error":
            self.gate.abort(result)
        else:
            self.gate.commit(result, name, call_id, str(getattr(outcome, "content", outcome)))
        return outcome

    async def awrap_tool_call(self, request: Any,
                             handler: Callable[[Any], Any]) -> Any:
        name, args, thread_id, call_id, (agent_id, context) = \
            self._request_parts(request)
        if name in CONTROL_TOOLS:
            return await self._acontrol_call(request, handler, name, args,
                                             thread_id, call_id, agent_id, context)
        result = await asyncio.to_thread(
            self.gate.adjudicate, tool_name=name, tool_input=args,
            thread_id=thread_id, tool_call_id=call_id,
            runtime_context=context, agent_id=agent_id)
        if not result.allow:
            return self._denied_message(name, call_id, result)
        if result.effect_id is not None and not await asyncio.to_thread(
                self.gate.claim, result):
            return self._dedup_message(name, call_id, result)
        try:
            outcome = await handler(request)
        except Exception:
            await asyncio.to_thread(self.gate.abort, result)
            raise
        if isinstance(outcome, ToolMessage) and outcome.status == "error":
            await asyncio.to_thread(self.gate.abort, result)
        else:
            await asyncio.to_thread(
                self.gate.commit, result, name, call_id,
                str(getattr(outcome, "content", outcome)))
        return outcome
