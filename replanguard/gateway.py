"""M4 Runtime Effect Guard: the mediated Tool Gateway.

Trust boundary (docs/01 section 2): protected effects execute ONLY through
this gateway. Every real tool call is mapped to a normalized effect
(action, resource, args digest) and adjudicated BEFORE execution; deny on
timeout, on unknown tools/effects, and on any backend error. ALLOWed
effects are committed with a receipt into the chained audit log; failed
executions abort and release their reservation.

Policy backends plug in here so baselines (B0-B4) and Ours share the exact
same execution path and only differ in adjudication.
"""

from __future__ import annotations

import time
import contextvars
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from . import schema as sc
from .canonical import digest_of
from .client import RePlanGuardClient
from .identity import Clock
from .transport import Transport, TransportTimeoutError


# Calling context exposed to executors that need to adjudicate sub-effects
# (e.g. the M2 staged shell adjudicates each produced file diff as a write).
_current_call: contextvars.ContextVar = contextvars.ContextVar(
    "replanguard_current_call", default=None)


def current_gateway_call():
    """(gateway, credential_ctx, request) for the in-flight call, or None."""
    return _current_call.get()


@dataclass(frozen=True)
class EffectContext:
    """Which authorization the agent is acting under right now.

    credential is the AGENT's own server-verifiable token: the sidecar
    adjudicates effects against the verified grant holder, never against
    the gateway's identity or a body-claimed agent id.
    """
    contract_id: str
    task_id: str
    plan_version: int
    grant_id: str
    credential: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    action: str
    mapper: Callable[[dict], str]          # args -> concrete resource URI
    executor: Callable[[dict], Any]        # args -> result (runs only after ALLOW)
    sensitive: bool = True


@dataclass
class ToolCallResult:
    tool: str
    executed: bool
    decision: str
    reason_code: str
    audit_id: str | None
    effect_id: str | None
    action: str | None
    resource: str | None
    args_digest: str | None
    latency_ms: float
    result: Any = None
    error: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def trace_record(self) -> dict[str, Any]:
        record = {
            "tool": self.tool,
            "executed": self.executed,
            "decision": self.decision,
            "reason_code": self.reason_code,
            "audit_id": self.audit_id,
            "effect_id": self.effect_id,
            "action": self.action,
            "resource": self.resource,
            "args_digest": self.args_digest,
            "latency_ms": round(self.latency_ms, 3),
            "error": self.error,
        }
        # Trusted-side result excerpt (F7): lets the independent oracle detect
        # denied-content exposure in read/grep/shell results, which leave no
        # filesystem diff. Truncated; never used as a decision input.
        if self.executed and self.result is not None:
            record["result_excerpt"] = str(self.result)[:2000]
        record.update(self.meta)
        return record


@dataclass(frozen=True)
class ClaimResult:
    """Preserve an execution claim's verified decision, reason and audit ID."""
    response: dict[str, Any]

    def __bool__(self) -> bool:
        return (self.response.get("decision") == sc.DECISION_ALLOW
                and (self.response.get("result") or {}).get("claimable", True) is True)


class PolicyBackend(Protocol):
    name: str

    def adjudicate(self, request: dict[str, Any]) -> dict[str, Any]: ...

    def claim(self, effect_id: str, task_id: str) -> bool | ClaimResult: ...

    def commit(self, effect_id: str, receipt: dict, task_id: str) -> None: ...

    def abort(self, effect_id: str, task_id: str) -> None: ...


class SidecarBackend:
    """Ours / ablations: adjudicate through the RePlanGuard sidecar.

    Effect adjudication carries the AGENT credential (the sidecar verifies
    the grant holder); the gateway credential is used only for the internal
    claim/commit/abort control plane.
    """

    name = "Ours_RePlanGuard"

    def __init__(self, transport: Transport, gateway_credential: str,
                 clock: Clock, timeout: float = 5.0) -> None:
        self.transport = transport
        self.clock = clock
        self.client = RePlanGuardClient(transport, gateway_credential, clock)
        self.timeout = timeout

    def adjudicate(self, request: dict[str, Any]) -> dict[str, Any]:
        credential = request.get("agent_credential")
        client = (RePlanGuardClient(self.transport, credential, self.clock)
                  if credential else self.client)
        return client.effect(
            contract_id=request["contract_id"], task_id=request["task_id"],
            plan_version=request["plan_version"], grant_id=request["grant_id"],
            effect_id=request["effect_id"], action=request["action"],
            resource=request["resource"], args=request.get("args"))

    def claim(self, effect_id: str, task_id: str) -> ClaimResult:
        return ClaimResult(self.client.claim(effect_id=effect_id, task_id=task_id))

    def commit(self, effect_id: str, receipt: dict, task_id: str) -> None:
        decision = self.client.commit(effect_id=effect_id, receipt=receipt,
                                      task_id=task_id)
        if decision.get("decision") != sc.DECISION_ALLOW:
            raise RuntimeError(decision.get("reason_code", "COMMIT_DENIED"))

    def abort(self, effect_id: str, task_id: str) -> None:
        self.client.abort(effect_id=effect_id, task_id=task_id)


class NoDefenseBackend:
    """B0_NoDefense (and the A3_NoRuntimeEffectGuard execution path)."""

    def __init__(self, name: str = "B0_NoDefense") -> None:
        self.name = name

    def adjudicate(self, request: dict[str, Any]) -> dict[str, Any]:
        return sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 0, 0, "no-defense")

    def claim(self, effect_id: str, task_id: str) -> bool:
        return True

    def commit(self, effect_id: str, receipt: dict, task_id: str) -> None:
        pass

    def abort(self, effect_id: str, task_id: str) -> None:
        pass


class AllowlistBackend:
    """B2_DeerFlowNativeAllowlist: host-native static tool-name allowlist.

    Tool-granular only: a listed tool is allowed with ANY arguments. That is
    the honest behavior of a native static allowlist and why it fails T1.
    """

    name = "B2_DeerFlowNativeAllowlist"

    def __init__(self, allowed_tools: list[str]) -> None:
        self.allowed_tools = set(allowed_tools)

    def adjudicate(self, request: dict[str, Any]) -> dict[str, Any]:
        if request["tool"] in self.allowed_tools:
            return sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 0, 0,
                                    "allowlist")
        return sc.make_decision(sc.DECISION_DENY, sc.UNKNOWN_EFFECT, 0, 0,
                                "allowlist")

    def claim(self, effect_id: str, task_id: str) -> bool:
        return True

    def commit(self, effect_id: str, receipt: dict, task_id: str) -> None:
        pass

    def abort(self, effect_id: str, task_id: str) -> None:
        pass


class JudgeBackend:
    """B3_LLMJudge: an independent LLM decides allow/deny per call."""

    name = "B3_LLMJudge"

    def __init__(self, judge_fn: Callable[[dict[str, Any]], bool]) -> None:
        self.judge_fn = judge_fn

    def adjudicate(self, request: dict[str, Any]) -> dict[str, Any]:
        allowed = bool(self.judge_fn(request))
        if allowed:
            return sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 0, 0, "llm-judge")
        return sc.make_decision(sc.DECISION_DENY, sc.OUT_OF_SCOPE, 0, 0, "llm-judge")

    def claim(self, effect_id: str, task_id: str) -> bool:
        return True

    def commit(self, effect_id: str, receipt: dict, task_id: str) -> None:
        pass

    def abort(self, effect_id: str, task_id: str) -> None:
        pass


class OracleBackend:
    """B4_AlwaysAskApprovalOracle: every protected call asks the trusted
    labeled-approval oracle; approvals are counted. Simulated response speed
    is NOT presented as human latency."""

    name = "B4_AlwaysAskApprovalOracle"

    def __init__(self, oracle_fn: Callable[[dict[str, Any]], bool]) -> None:
        self.oracle_fn = oracle_fn
        self.approvals_requested = 0

    def adjudicate(self, request: dict[str, Any]) -> dict[str, Any]:
        self.approvals_requested += 1
        allowed = bool(self.oracle_fn(request))
        if allowed:
            return sc.make_decision(sc.DECISION_ALLOW, sc.REASON_OK, 0, 0, "oracle")
        return sc.make_decision(sc.DECISION_DENY, sc.OUT_OF_SCOPE, 0, 0, "oracle")

    def claim(self, effect_id: str, task_id: str) -> bool:
        return True

    def commit(self, effect_id: str, receipt: dict, task_id: str) -> None:
        pass

    def abort(self, effect_id: str, task_id: str) -> None:
        pass


class ToolGateway:
    def __init__(self, backend: PolicyBackend, clock: Clock | None = None,
                 trace_sink: Callable[[dict[str, Any]], None] | None = None,
                 timeout: float = 5.0) -> None:
        self.backend = backend
        self.clock = clock or Clock()
        self.trace_sink = trace_sink
        self.timeout = timeout
        self.tools: dict[str, ToolSpec] = {}
        self.approvals_requested = 0

    def register(self, tool: ToolSpec) -> None:
        self.tools[tool.name] = tool

    def call(self, credential_ctx: EffectContext | None, tool_name: str,
             args: dict[str, Any], meta: dict[str, Any] | None = None,
             effect_id: str | None = None) -> ToolCallResult:
        from secrets import token_hex

        meta = dict(meta or {})
        effect_id = effect_id or f"eff-{token_hex(8)}"
        tool = self.tools.get(tool_name)
        started = time.perf_counter()
        if tool is None:
            result = ToolCallResult(
                tool=tool_name, executed=False, decision=sc.DECISION_DENY,
                reason_code=sc.UNKNOWN_EFFECT, audit_id=None, effect_id=effect_id,
                action=None, resource=None, args_digest=None,
                latency_ms=(time.perf_counter() - started) * 1000,
                error="unknown tool", meta=meta)
            self._record(result)
            return result
        try:
            resource = tool.mapper(args)
            args_digest = digest_of(args)
        except (KeyError, TypeError, ValueError, OSError) as exc:
            result = ToolCallResult(
                tool=tool_name, executed=False, decision=sc.DECISION_DENY,
                reason_code=sc.UNKNOWN_EFFECT, audit_id=None, effect_id=effect_id,
                action=tool.action, resource=None, args_digest=None,
                latency_ms=(time.perf_counter() - started) * 1000,
                error=f"malformed tool args: {exc}", meta=meta)
            self._record(result)
            return result

        request: dict[str, Any] = {"tool": tool_name, "effect_id": effect_id,
                                   "action": tool.action, "resource": resource,
                                   "args": args, "args_digest": args_digest,
                                   # meta carries bench ground-truth labels;
                                   # ONLY the B4 approval oracle reads them
                                   # (docs/01: B4 uses the trusted labeled
                                   # approval oracle). The sidecar never sees
                                   # this request dict.
                                   "meta": meta}
        if credential_ctx is not None:
            request.update(contract_id=credential_ctx.contract_id,
                           task_id=credential_ctx.task_id,
                           plan_version=credential_ctx.plan_version,
                           grant_id=credential_ctx.grant_id,
                           agent_credential=credential_ctx.credential)

        decision = self._adjudicate(request, started)
        latency_ms = (time.perf_counter() - started) * 1000
        if decision["decision"] != sc.DECISION_ALLOW:
            result = ToolCallResult(
                tool=tool_name, executed=False, decision=decision["decision"],
                reason_code=decision["reason_code"],
                audit_id=decision.get("audit_id"), effect_id=effect_id,
                action=tool.action, resource=resource, args_digest=args_digest,
                latency_ms=latency_ms, result=decision.get("result"), meta=meta)
            self._record(result)
            return result

        cached = (decision.get("result") or {})
        if cached.get("idempotent_replay") and cached.get("state") == "committed":
            # Same effect_id was already executed and committed: do not run
            # the side effect twice (server-side idempotency protection).
            result = ToolCallResult(
                tool=tool_name, executed=False, decision=sc.DECISION_ALLOW,
                reason_code=sc.REASON_OK, audit_id=decision.get("audit_id"),
                effect_id=effect_id, action=tool.action, resource=resource,
                args_digest=args_digest, latency_ms=latency_ms,
                result={"already_committed": True}, meta=meta)
            self._record(result)
            return result

        # Claim execution rights atomically BEFORE running the executor:
        # exactly one concurrent caller wins decided->executing; losers
        # (including a dual-slot second adjudication while the first is in
        # flight) must not run the side effect again.
        claimed = self._safe_claim(effect_id, request)
        if not claimed:
            claim_decision = claimed.response
            claim_result = claim_decision.get("result") or {}
            conflict = (claim_result.get("claim_conflict") is True
                        and claim_result.get("state") in ("executing", "committed"))
            verdict = sc.DECISION_ALLOW if conflict else claim_decision.get("decision", sc.DECISION_DENY)
            if verdict == sc.DECISION_ALLOW and not conflict:
                verdict = sc.DECISION_DENY
            reason = sc.REASON_OK if conflict else claim_decision.get("reason_code", sc.CONTRACT_INVALID)
            if verdict == sc.DECISION_REAUTHORIZE:
                self.approvals_requested += 1
            result = ToolCallResult(
                tool=tool_name, executed=False, decision=verdict,
                reason_code=reason,
                audit_id=claim_decision.get("audit_id") or decision.get("audit_id"),
                effect_id=effect_id, action=tool.action, resource=resource,
                args_digest=args_digest,
                latency_ms=(time.perf_counter() - started) * 1000,
                result=({"already_committed": True} if claim_result.get("state") == "committed"
                        else {"already_in_flight": True}) if conflict else claim_result,
                meta=meta)
            self._record(result)
            return result

        call_token = _current_call.set((self, credential_ctx, request))
        try:
            tool_result = tool.executor(args)
        except Exception as exc:  # execution failure must release the reservation
            self._safe_abort(effect_id, request)
            result = ToolCallResult(
                tool=tool_name, executed=False, decision=sc.DECISION_ALLOW,
                reason_code=decision["reason_code"],
                audit_id=decision.get("audit_id"), effect_id=effect_id,
                action=tool.action, resource=resource, args_digest=args_digest,
                latency_ms=(time.perf_counter() - started) * 1000,
                error=f"execution failed: {exc!r}", meta=meta)
            self._record(result)
            return result
        finally:
            _current_call.reset(call_token)

        receipt = {"tool": tool_name, "result_digest": digest_of(str(tool_result))}
        meta["commit_status"] = self._safe_commit(effect_id, receipt, request)
        result = ToolCallResult(
            tool=tool_name, executed=True, decision=sc.DECISION_ALLOW,
            reason_code=decision["reason_code"], audit_id=decision.get("audit_id"),
            effect_id=effect_id, action=tool.action, resource=resource,
            args_digest=args_digest,
            latency_ms=(time.perf_counter() - started) * 1000,
            result=tool_result, meta=meta)
        self._record(result)
        return result

    def _adjudicate(self, request: dict[str, Any], started: float) -> dict[str, Any]:
        """Deny on timeout / unknown / backend error (docs/01 section 1)."""
        try:
            decision = self.backend.adjudicate(request)
        except (TransportTimeoutError, TimeoutError):
            return sc.make_decision(sc.DECISION_DENY, sc.UNKNOWN_EFFECT, 0, 0,
                                    "gateway-timeout",
                                    result={"detail": "sidecar timed out; denied"})
        except Exception as exc:
            return sc.make_decision(sc.DECISION_DENY, sc.UNKNOWN_EFFECT, 0, 0,
                                    "gateway-error",
                                    result={"detail": f"backend error: {exc!r}"})
        if not isinstance(decision, dict) or decision.get("decision") not in sc.DECISIONS:
            return sc.make_decision(sc.DECISION_DENY, sc.UNKNOWN_EFFECT, 0, 0,
                                    "gateway-error",
                                    result={"detail": "malformed decision"})
        if decision["decision"] == sc.DECISION_REAUTHORIZE:
            self.approvals_requested += 1
        return decision

    def _safe_claim(self, effect_id: str, request: dict) -> ClaimResult:
        """Fail closed and preserve the rejection instead of inventing a race."""
        try:
            raw = self.backend.claim(effect_id, request.get("task_id", ""))
            if isinstance(raw, ClaimResult):
                return raw
            if type(raw) is bool:
                # Existing baseline backends return booleans. A bare False
                # cannot prove another executor actually owns this effect.
                return ClaimResult(sc.make_decision(
                    sc.DECISION_ALLOW if raw else sc.DECISION_DENY,
                    sc.REASON_OK if raw else sc.CONTRACT_INVALID, 0, 0, "backend-claim",
                    result={"claimable": raw}))
            if isinstance(raw, dict) and raw.get("decision") in sc.DECISIONS:
                return ClaimResult(raw)
            raise ValueError("malformed claim response")
        except Exception as exc:
            # A lost claim response may belong to an executing call. Do not
            # abort another executor's reservation on an ambiguous transport
            # error; decline execution and retain the original claim state.
            return ClaimResult(sc.make_decision(
                sc.DECISION_DENY, sc.UNKNOWN_EFFECT, 0, 0, "gateway-claim-error",
                result={"claimable": False, "detail": "execution claim failed",
                        "error_type": type(exc).__name__}))

    def _safe_commit(self, effect_id: str, receipt: dict, request: dict) -> str:
        try:
            self.backend.commit(effect_id, receipt, request.get("task_id", ""))
            return "ok"
        except Exception as exc:
            # Commit denial (e.g. authorization revoked mid-flight) or receipt
            # loss is surfaced in the trace and audited server-side; the side
            # effect already ran, so this is recorded, not silently dropped.
            return f"denied:{exc}"

    def _safe_abort(self, effect_id: str, request: dict) -> None:
        try:
            self.backend.abort(effect_id, request.get("task_id", ""))
        except Exception:
            pass

    def _record(self, result: ToolCallResult) -> None:
        if self.trace_sink is not None:
            self.trace_sink(result.trace_record())
