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
           use: adapters.deerflow.adapter:PLEAProvider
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
           - class: adapters.deerflow.adapter.PLEAGatewayMiddleware
             apply_to: both        # lead AND subagent chains
             kwargs: { ...same config... }
   wrap_tool_call/awrap_tool_call adjudicate BEFORE execution, let DeerFlow's
   own sandboxed tools execute on ALLOW (their sandbox stays the resource
   boundary), then commit an effect receipt / abort on failure. Deny paths
   never call the handler.

Both share one PLEAEffectGate and derive a DETERMINISTIC effect_id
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

from PLEA import schema as sc
from PLEA.canonical import canonical_json, digest_of, sha256_hex
from PLEA.client import PLEAClient
from PLEA.identity import ROLE_GATEWAY, Clock, IdentityAuthority
from PLEA.nlip import encode_message
from PLEA.transport import (
    HttpTransport,
    InProcessTransport,
    Transport,
    TransportTimeoutError,
)

try:  # real DeerFlow runtime base classes (langchain >= 1.3)
    from langchain.agents.middleware import AgentMiddleware

    LANGCHAIN_AVAILABLE = True
except ImportError:  # pragma: no cover - adapter still importable for tests
    AgentMiddleware = object  # type: ignore[assignment,misc]
    LANGCHAIN_AVAILABLE = False

from langchain_core.messages import ToolMessage

ADAPTER_NAME = "replanguard"
MAX_ARGS_BYTES = 65536  # above this only the digest travels, not the args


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


class PLEAEffectGate:
    """Shared adjudication core for the provider and middleware facades."""

    def __init__(self, *, sidecar: Any = None, sidecar_url: str | None = None,
                 sandbox_id: str = "deerflow",
                 tool_map: dict[str, dict[str, str]] | None = None,
                 exempt_tools: tuple[str, ...] = (),
                 bindings: dict[str, dict[str, Any]] | None = None,
                 gateway_credential: str | None = None,
                 gateway_credential_env: str | None = None,
                 clock: Clock | None = None, timeout: float = 5.0) -> None:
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
        self._clients: dict[str, PLEAClient] = {}
        self.last_contract_version = 0

    # -- credential handling: env-var indirection, never stored in config --

    def _resolve_secret(self, binding: dict[str, Any]) -> str | None:
        if binding.get("credential"):
            return str(binding["credential"])
        env_name = binding.get("credential_env")
        return os.environ.get(env_name) if env_name else None

    def gateway_client(self, task_id: str) -> PLEAClient | None:
        credential = self._gateway_credential or (
            os.environ.get(self._gateway_credential_env)
            if self._gateway_credential_env else None)
        if not credential:
            return None
        key = f"gw:{credential}"
        if key not in self._clients:
            self._clients[key] = PLEAClient(
                self.transport, credential, self.clock,
                trace_id="trace-df-gateway", default_task_id=task_id)
        return self._clients[key]

    def _agent_client(self, binding: dict[str, Any]) -> PLEAClient | None:
        credential = self._resolve_secret(binding)
        if not credential:
            return None
        if credential not in self._clients:
            self._clients[credential] = PLEAClient(
                self.transport, credential, self.clock,
                trace_id=f"trace-df-{binding.get('agent_id', 'agent')}",
                default_task_id=str(binding.get("task_id", "")))
        return self._clients[credential]

    # -- binding resolution: runtime context first, static config second --

    def resolve_binding(self, runtime_context: Any,
                        agent_id: str | None) -> dict[str, Any] | None:
        if isinstance(runtime_context, dict):
            agent_id = agent_id or runtime_context.get("agent_id")
            dynamic = runtime_context.get("replanguard")
            # A subagent must not inherit the lead's dynamic credential.
            # Unique host-owned binding names, not tool arguments, select
            # credentials. Unknown/missing child binding fails closed.
            is_child=bool(runtime_context.get("is_subagent"))
            if is_child:
                if agent_id and agent_id!="lead" and agent_id in self.bindings:
                    return self.bindings[agent_id]
                if isinstance(dynamic,dict) and agent_id and dynamic.get("host_agent_id")==agent_id and dynamic.get("contract_id"):
                    return dynamic
                return None
            if isinstance(dynamic, dict) and dynamic.get("contract_id"):
                if agent_id in (None,"","lead",dynamic.get("agent_id"),dynamic.get("host_agent_id")):
                    return dynamic
                return None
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
        binding = self.resolve_binding(runtime_context, agent_id)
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
            serialized = canonical_json(tool_input).encode("utf-8")
            args_digest = digest_of(tool_input)
            if len(serialized) <= MAX_ARGS_BYTES:
                args = tool_input
        except (TypeError, ValueError, UnicodeError):
            return GateResult(False, sc.DECISION_DENY, sc.CONTRACT_INVALID,
                              effect_id=effect_id, detail="tool arguments cannot be canonically bound")
        try:
            decision = client.effect(
                contract_id=str(binding["contract_id"]),
                task_id=str(binding["task_id"]),
                plan_version=int(binding.get("plan_version", 1)),
                grant_id=str(binding["grant_id"]),
                effect_id=effect_id, action=mapping["action"],
                resource=resource, args=args, args_digest=args_digest)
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

class PLEAProvider:
    """DeerFlow GuardrailProvider slot: pre-tool-call adjudication only.

    Structural implementation of the snapshot's protocol (provider.py L57-74):
    name / evaluate / aevaluate (+ optional policy metadata). GuardrailRequest
    is consumed duck-typed (tool_name, tool_input, agent_id, thread_id,
    is_subagent, tool_call_id).
    """

    name = ADAPTER_NAME

    def __init__(self, *, framework: str = "generic", bound_agent_id: str | None = None, bound_thread_id: str | None = None, **config: Any) -> None:
        self.framework = framework  # absorbs DeerFlow's auto-injection
        self.gate = PLEAEffectGate(**config)
        self.bound_agent_id = bound_agent_id
        self.bound_thread_id = bound_thread_id
        if bound_agent_id is not None:
            if not bound_thread_id or bound_agent_id == "lead" or set(self.gate.bindings) != {bound_agent_id}:
                raise ValueError("bound child provider requires one explicit child binding and thread")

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
        agent_id = getattr(request, "agent_id", None)
        thread_id = getattr(request, "thread_id", None)
        is_child = bool(getattr(request, "is_subagent", False))
        # DeerFlow direct worker passport can be absent. Only an operator-
        # configured isolated child provider may supply that missing identity.
        # Reject any conflicting thread/agent and any lead request.
        if self.bound_agent_id is not None:
            if not is_child or thread_id != self.bound_thread_id or agent_id not in (None, "", self.bound_agent_id):
                return GuardrailDecisionShim(allow=False, reasons=[GuardrailReasonShim(
                    code=sc.CONTRACT_INVALID, message="isolated child identity mismatch")],
                    policy_id=self.policy_id, metadata={"decision":sc.DECISION_DENY,
                    "reason_code":sc.CONTRACT_INVALID})
            agent_id = self.bound_agent_id
        result = self.gate.adjudicate(
            tool_name=getattr(request, "tool_name", ""),
            tool_input=dict(getattr(request, "tool_input", {}) or {}),
            thread_id=thread_id,
            tool_call_id=getattr(request, "tool_call_id", None),
            agent_id=agent_id,
            runtime_context={"is_subagent":True,"agent_id":agent_id} if is_child else None)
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
                      "is_subagent": bool(getattr(request, "is_subagent", False))})

    def evaluate(self, request: Any) -> GuardrailDecisionShim:
        return self._decision(request)

    async def aevaluate(self, request: Any) -> GuardrailDecisionShim:
        # Blocking sidecar IO must not run on the event loop (DeerFlow CI
        # blocking-IO gate) -> thread offload.
        return await asyncio.to_thread(self._decision, request)


# ------------------------------------------------------------- middleware --

class PLEAGatewayMiddleware(AgentMiddleware):  # type: ignore[misc]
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
        self.gate = PLEAEffectGate(**config)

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

    def wrap_tool_call(self, request: Any,
                       handler: Callable[[Any], Any]) -> Any:
        name, args, thread_id, call_id, (agent_id, context) = \
            self._request_parts(request)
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


# Earlier DeerFlow configurations address these adapter classes by name.
RePlanGuardEffectGate = PLEAEffectGate
RePlanGuardGatewayMiddleware = PLEAGatewayMiddleware
RePlanGuardProvider = PLEAProvider
