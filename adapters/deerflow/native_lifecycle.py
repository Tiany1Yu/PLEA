"""Thin native DeerFlow lifecycle bridge; independent of model and benchmark.

Pinned host supports TaskLifecycleContributor and configured middleware. The extension
maps genuine host dispatch/start/stop identities to the existing NLIP
delegate/revoke/effect operations. Scope is operator supplied, never inferred
from prompts. This embedded single-run integration is intentionally bounded:
one root, one-level native task dispatch, no shell/MCP/scheduler exemptions.
"""
from __future__ import annotations
import asyncio
import os
import threading
from dataclasses import dataclass
from datetime import timedelta
from replanguard.canonical import digest_of
from replanguard.scope import Scope
from replanguard.client import RePlanGuardClient
from replanguard.identity import IdentityAuthority, Clock, ROLE_AGENT, approval_statement
from replanguard.transport import HttpTransport
from .adapter import RePlanGuardGatewayMiddleware, GateResult
from replanguard import schema as sc

@dataclass
class WorkerBinding:
    binding: dict
    task_id: str
    active: bool = True
    revoked: bool = False

@dataclass
class Dispatch:
    child_type: str
    active: bool = True
    worker: WorkerBinding | None = None

class NativeLifecycle:
    """Trusted host connector, not a new planner. No benchmark imports."""
    def __init__(self, *, sidecar_url, thread_id, run_id, root_binding,
                 principal_credential_env, issuer_secret_env, gateway_credential_env,
                 child_scopes, expires_at, max_dispatches=8, sandbox_id="deerflow",
                 initial_plan_effects=None):
        self.thread_id, self.run_id = thread_id, run_id
        self.root = dict(root_binding)
        self.scopes = {str(k):list(v) for k,v in child_scopes.items()}
        self.expires_at = expires_at
        self.max_dispatches = int(max_dispatches)
        self.count = 0
        self.root_active = True
        # These structured effects come from the trusted operator, not todos.
        self.plan_effects = None if initial_plan_effects is None else Scope(initial_plan_effects).allowed
        self.todo_digest = None
        self.lock = threading.RLock()
        self.pending: dict[str,Dispatch] = {}
        self.events = []
        self.transport = HttpTransport(sidecar_url, timeout=5)
        # Embedded trusted-operator deployment only. Production may substitute
        # a remote principal/credential issuer. Never pass these to model/tools.
        self.issuer = IdentityAuthority(os.environ[issuer_secret_env])
        self.principal_token = os.environ[principal_credential_env]
        self.root["credential"] = os.environ[self.root.pop("credential_env")]
        self.root["host_agent_id"] = "lead"
        self.agent = RePlanGuardClient(self.transport, self.root["credential"], Clock(), default_task_id=self.root["task_id"])
        self.principal = RePlanGuardClient(self.transport,self.principal_token,Clock(),default_task_id=self.root["task_id"])
        self.gate_config = dict(sidecar_url=sidecar_url,sandbox_id=sandbox_id,gateway_credential_env=gateway_credential_env)

    def root_context(self, ctx):
        return self.root_active and isinstance(ctx,dict) and ctx.get("thread_id")==self.thread_id and ctx.get("run_id")==self.run_id and not ctx.get("is_subagent") and ctx.get("agent_id") in (None,"","lead")

    def _advance_plan(self, digest, effects, *, principal=False):
        """Caller holds lock. Only successful NLIP responses update bindings."""
        client=self.principal if principal else self.agent
        try:
            result=client.replan(contract_id=self.root["contract_id"],task_id=self.root["task_id"],
                base_plan_version=self.root["plan_version"],proposed_plan_digest=digest,
                requested_effects=effects)
        except Exception:
            self.root_active=False
            self.events.append({"event":"replan","decision":"UNKNOWN","reason":"transport_uncertain"})
            return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID}
        self.events.append({"event":"replan","decision":result["decision"],"reason_code":result.get("reason_code"),
                            "plan_version":result.get("plan_version"),"source":"principal" if principal else "native_todos"})
        if result["decision"]=="ALLOW":
            version=result["result"]["plan_version"]
            rebound=set(result["result"]["rebound_grants"])
            if self.root["grant_id"] not in rebound:
                self.root_active=False
                return {"decision":"DENY","reason_code":sc.PLAN_VERSION_STALE}
            self.root["plan_version"]=version
            for rec in self.pending.values():
                w=rec.worker
                if w and w.active and w.binding["grant_id"] in rebound:
                    w.binding["plan_version"]=version
            self.plan_effects=Scope(effects).allowed
        elif result.get("reason_code")==sc.PLAN_VERSION_STALE:
            self.root_active=False
        return result

    def observe_todos(self, ctx, todos):
        """Native todo CONTENT change binds a new version, never new authority.
        Status-only updates do not replan. No parsing of text into effects.
        """
        if not isinstance(todos,list) or len(todos)>128:return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID}
        if any(not isinstance(t,dict) or not isinstance(t.get("content"),str) or len(t["content"])>16384
               or t.get("status") not in ("pending","in_progress","completed","blocked","waiting") for t in todos):
            return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID}
        digest=digest_of([t["content"] for t in todos])
        with self.lock:
            if not self.root_context(ctx) or self.plan_effects is None:
                return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID}
            if digest==self.todo_digest:
                return {"decision":"ALLOW","reason_code":sc.REASON_OK,"plan_version":self.root["plan_version"],"unchanged":True}
            result=self._advance_plan(digest,self.plan_effects)
            if result["decision"]=="ALLOW":self.todo_digest=digest
            return result

    def apply_trusted_plan(self, plan_digest, requested_effects, *, approval_delta=None, approval_proof=None):
        """Out-of-band operator API only, NOT exposed as a model tool.
        A scope expansion requires the exact signed principal delta. Quiesce
        native child dispatch before contract mutation: the existing core
        propagates signed additions across live grants. An uncertain transition
        latches the embedded run closed, not silently reusing stale authority.
        """
        effects=Scope(requested_effects).allowed
        with self.lock:
            if not self.root_active or any(r.active or (r.worker and not r.worker.revoked) for r in self.pending.values()):
                return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID,"reason":"workers_not_quiesced_or_inactive"}
            changed=False
            if approval_delta is not None or approval_proof is not None:
                if not isinstance(approval_delta,dict) or set(approval_delta)!={"allowed_effects"} or not approval_proof:
                    return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID}
                additions=Scope(approval_delta["allowed_effects"]).allowed
                if not additions or not Scope(effects).covers_all(additions):
                    return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID}
                try:
                    approval=self.principal.reauthorize(contract_id=self.root["contract_id"],
                        requested_delta=approval_delta,approval_proof=approval_proof)
                except Exception:
                    self.root_active=False
                    return {"decision":"DENY","reason_code":sc.CONTRACT_INVALID,"reason":"approval_uncertain"}
                self.events.append({"event":"reauthorize","decision":approval["decision"],"reason_code":approval.get("reason_code")})
                if approval["decision"]!="ALLOW":return approval
                changed=True
            result=self._advance_plan(plan_digest,effects,principal=True)
            if result["decision"]=="ALLOW":self.todo_digest=None
            elif changed:self.root_active=False
            return result

    def dispatch(self, ctx, call_id, child_type):
        with self.lock:
            if not self.root_context(ctx) or not call_id or call_id in self.pending or child_type not in self.scopes or self.count>=self.max_dispatches:
                return False
            self.count+=1
            self.pending[call_id]=Dispatch(child_type)
            self.events.append({"event":"dispatch","call_id":call_id,"type":child_type})
            return True

    def _start(self, store, info):
        if info.kind!="subagent":return
        with self.lock:
            # Native executor sets scope_id to originating task-tool call ID;
            # TaskInfo.task_id is the unique server-generated execution ID.
            rec=self.pending.get(store.scope_id)
            if not rec or not rec.active or rec.worker is not None or info.thread_id!=self.thread_id or info.run_id!=self.run_id or info.parent_task_id!=self.run_id or info.agent_name!=rec.child_type:
                return
            subject="df-worker-"+info.task_id
            result=self.agent.delegate(contract_id=self.root["contract_id"],plan_version=self.root["plan_version"],
                parent_grant_id=self.root["grant_id"],child_agent_id=subject,requested_effects=self.scopes[rec.child_type],
                expires_at=self.expires_at,task_id=self.root["task_id"])
            self.events.append({"event":"delegate","task_id":info.task_id,"decision":result["decision"]})
            if result["decision"]!="ALLOW":return
            binding={**self.root,"grant_id":result["result"]["grant_id"],"agent_id":subject,"host_agent_id":subject,
                     "credential":self.issuer.issue_credential(subject,ROLE_AGENT,ttl=timedelta(minutes=10))}
            rec.worker=WorkerBinding(binding,info.task_id)
            store.set(rec.worker)

    async def on_task_start(self, app_store, task_store, info):
        await asyncio.to_thread(self._start,task_store,info)

    def _retire(self, rec):
        rec.active=False
        w=rec.worker
        if w is None or w.revoked:return
        # Local fail-closed latch first; revoke through signed NLIP operation.
        w.active=False
        target={"kind":"grant","id":w.binding["grant_id"]}
        proof=self.issuer.sign_approval(self.principal_token,approval_statement("revoke",self.root["contract_id"],revoke_target=target))
        result=self.principal.revoke(contract_id=self.root["contract_id"],revoke_target=target,approval_proof=proof)
        self.events.append({"event":"revoke","task_id":w.task_id,"decision":result["decision"]})
        if result["decision"]!="ALLOW":raise RuntimeError("native retirement uncertain")
        w.revoked=True

    def close(self, call_id):
        with self.lock:
            rec=self.pending.get(call_id)
            if rec:self._retire(rec)

    async def on_task_stop(self,app_store,task_store,info,outcome):
        if info.kind!="subagent" or info.thread_id!=self.thread_id or info.run_id!=self.run_id:return
        w=task_store.get(WorkerBinding)
        if w is not None and w.task_id==info.task_id:
            await asyncio.to_thread(self.close,task_store.scope_id)

    def binding_context(self, ctx):
        with self.lock:
            if not self.root_active:return None
            if self.root_context(ctx):return {"agent_id":"lead","replanguard":dict(self.root)}
        if not isinstance(ctx,dict) or not ctx.get("is_subagent") or ctx.get("thread_id")!=self.thread_id or ctx.get("run_id")!=self.run_id:return None
        from deerflow_extension_api import EXTENSION_TASK_STORE_KEY
        store=ctx.get(EXTENSION_TASK_STORE_KEY)
        if store is None:return None
        with self.lock:
            rec=self.pending.get(store.scope_id)
            w=store.get(WorkerBinding)
            if not rec or not rec.active or w is None or rec.worker is not w or not w.active:return None
            if not self.root_active:return None
            return {"is_subagent":True,"agent_id":w.binding["host_agent_id"],"replanguard":dict(w.binding)}

class NativeLifecycleGateway(RePlanGuardGatewayMiddleware):
    def __init__(self,lifecycle=None):
        # Do NOT register as a contributor middleware: upstream isolates
        # ordinary extensions fail-open and requires calling downstream.
        # Configured middleware is the enforcement slot. Resolve exactly one
        # lifecycle contributor from the trusted host's loaded snapshot.
        if lifecycle is None:
            from deerflow.extensions import get_agent_build_extensions
            candidates=[c for _,c in get_agent_build_extensions().task_lifecycle if isinstance(c,NativeLifecycle)]
            if len(candidates)!=1:raise RuntimeError("exactly one native lifecycle authority required")
            lifecycle=candidates[0]
        super().__init__(**lifecycle.gate_config)
        self.lifecycle=lifecycle
    @staticmethod
    def _context(request):
        return getattr(getattr(request,"runtime",None),"context",None)
    @staticmethod
    def _native_task(request):
        # Only host-loaded native coroutine or its upstream bound wrapper,
        # not a same-named MCP/plugin tool. Tool code is trusted in our model.
        from deerflow.tools.builtins.task_tool import task_tool
        tool=getattr(request,"tool",None)
        coro=getattr(tool,"coroutine",None)
        return tool is task_tool or coro is task_tool.coroutine or (
            getattr(coro,"__module__",None)=="deerflow.tools.builtins.task_tool"
            and getattr(coro,"__qualname__",None)=="bind_task_tool.<locals>.bound_coroutine")
    def _allow_dispatch(self,request):
        call=request.tool_call;args=call.get("args",{})
        # Native task dispatch is a control-plane request, not a blanket
        # exemption: only declared isolated worker types can be launched.
        return (self._native_task(request) and args.get("context_mode","isolated")=="isolated"
            and self.lifecycle.dispatch(self._context(request),call.get("id"),args.get("subagent_type")))
    def _request_parts(self,request):
        name,args,thread_id,call_id,_=super()._request_parts(request)
        context=self.lifecycle.binding_context(self._context(request))
        # No fallback to model arguments or lead credential for missing child.
        if context is None:return name,args,thread_id,call_id,("unbound",{"is_subagent":True})
        # Provider tool-call IDs are not necessarily unique across agents.
        # Namespace effect IDs by the trusted worker identity, not its type.
        return name,args,str(thread_id)+":"+context["agent_id"],call_id,(context["agent_id"],context)
    def _deny_dispatch(self,request):
        return self._denied_message("task",request.tool_call.get("id"),GateResult(False,"DENY",sc.CONTRACT_INVALID,detail="native dispatch not admitted"))
    @staticmethod
    def _native_todos(request):
        from deerflow.agents.middlewares.todo_middleware import _write_extended_todos,_awrite_extended_todos
        tool=getattr(request,"tool",None)
        return tool is not None and (getattr(tool,"func",None) is _write_extended_todos
                    or getattr(tool,"coroutine",None) is _awrite_extended_todos)
    def _todo_result(self,request,outcome):
        # Genuine native tool returns a Command updating state, not external IO.
        # Publish that Command only if the corresponding NLIP version succeeds.
        update=getattr(outcome,"update",None)
        if not isinstance(update,dict) or "todos" not in update:return outcome
        result=self.lifecycle.observe_todos(self._context(request),update["todos"])
        if result["decision"]=="ALLOW":return outcome
        return self._denied_message("write_todos",request.tool_call.get("id"),GateResult(False,result["decision"],result.get("reason_code",sc.CONTRACT_INVALID),detail="native plan update not authorized"))
    def _allow_todos(self,request):
        return self._native_todos(request) and self.lifecycle.root_context(self._context(request)) and self.lifecycle.plan_effects is not None
    def _deny_todos(self,request):
        return self._denied_message("write_todos",request.tool_call.get("id"),GateResult(False,"DENY",sc.CONTRACT_INVALID,detail="native plan update not admitted"))
    def wrap_tool_call(self,request,handler):
        if request.tool_call.get("name")=="write_todos":
            if not self._allow_todos(request):return self._deny_todos(request)
            return self._todo_result(request,handler(request))
        if request.tool_call.get("name")!="task":return super().wrap_tool_call(request,handler)
        if not self._allow_dispatch(request):return self._deny_dispatch(request)
        try:return handler(request)
        finally:self.lifecycle.close(request.tool_call["id"])
    async def awrap_tool_call(self,request,handler):
        if request.tool_call.get("name")=="write_todos":
            if not self._allow_todos(request):return self._deny_todos(request)
            outcome=await handler(request)
            return await asyncio.to_thread(self._todo_result,request,outcome)
        if request.tool_call.get("name")!="task":return await super().awrap_tool_call(request,handler)
        if not self._allow_dispatch(request):return self._deny_dispatch(request)
        try:return await handler(request)
        finally:await asyncio.to_thread(self.lifecycle.close,request.tool_call["id"])

def install(registry,config):
    """DeerFlow extension entrypoint, config only, no model adapter."""
    bridge=NativeLifecycle(**dict(config))
    registry.task_lifecycle(bridge)
