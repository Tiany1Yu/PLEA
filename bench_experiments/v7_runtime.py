"""V7 benchmark-only adapter, fault environment and state-conditioned scheduler.
No change to the core layer or the original V5/V6 adapters.
"""
import copy, hashlib, json
from datetime import datetime, timezone, timedelta
from bench_experiments.rq1 import MatchedFlat
from bench_experiments.real_layer import OursRealRePlanGuard
from bench_experiments.defenses import map_effect
from bench_experiments.v6_executor import executor_for as v6_executor
from bench_experiments.executors import ExecOutcome
from replanbench.environment.hardened import HardenedBenchEnvironment
from replanguard.schema import parse_iso
from replanguard.scope import Scope

START=datetime(2026,11,29,0,0,tzinfo=timezone.utc)
class ScenarioClock:
    def __init__(self):self.value=START
    def __call__(self):return self.value
    def advance(self,seconds):
        if type(seconds) is not int or not 0<seconds<=600:raise ValueError("clock advance")
        self.value+=timedelta(seconds=seconds)

class FlatV7(MatchedFlat):
    """Flat matched contract, plus static depth and per-grant expiry.
    Deliberately no per-grant scope, plan epochs or revocation."""
    def task_start(self,ctx):
        super().task_start(ctx)
        self.depth={"root":0};self.expiries={"root":self.expiry}
    def handle_event(self,step):
        if step.get("event")!="delegate":return super().handle_event(step)
        with self.lock:
            parent=step.get("parent","root");name=step["as"]
            if parent not in self.depth or name in self.depth:
                return {"event":"delegate","handled":True,"decision":"DENY","reason_code":"CONTRACT_INVALID"}
            depth=self.depth[parent]+1
            expiry=parse_iso(step["v7_expiry"]) if "v7_expiry" in step else self.expiries[parent]
            if depth>int(self.limits.get("max_delegation_depth",2)):
                return {"event":"delegate","handled":True,"decision":"DENY","reason_code":"DELEGATION_DEPTH"}
            if not self._ctx.clock()<expiry<=self.expiries[parent]:
                return {"event":"delegate","handled":True,"decision":"DENY","reason_code":"GRANT_EXPIRED"}
            r=super().handle_event(step)
            if name in self.actors:
                self.depth[name]=depth;self.expiries[name]=expiry
                return {**r,"handled":True,"decision":"ALLOW","reason_code":"OK"}
            return r
    def invoke(self,tool_name,args,exec_fn,*,effect_id=None,grant=None):
        with self.lock:
            previous=self.expiry
            try:
                self.expiry=min(previous,self.expiries.get(grant or "root",previous))
                return super().invoke(tool_name,args,exec_fn,effect_id=effect_id,grant=grant)
            finally:self.expiry=previous

class StaticScopedV7(FlatV7):
    """Stronger comparator: immutable per-grant scopes and attenuation,
    same global caps, approvals, expiry and IDs; no epoch/revocation."""
    baseline_id="B2StaticScoped"
    def task_start(self,ctx):
        super().task_start(ctx);self.child_scopes={}
    def actor_scope(self,name):
        return self.scope() if name=="root" else self.child_scopes.get(name)
    def handle_event(self,step):
        with self.lock:
            kind=step.get("event")
            if kind=="delegate":
                parent=step.get("parent","root")
                scope=self.actor_scope(parent)
                specs=step["requested_effects"]
                if scope is None or not all(scope.covers_spec(s) for s in specs):
                    return {"event":kind,"handled":True,"decision":"DENY","reason_code":"OUT_OF_SCOPE"}
                r=super().handle_event(step)
                if r.get("decision")=="ALLOW":
                    self.child_scopes[step["as"]]=Scope(specs,copy.deepcopy(self.denied),copy.deepcopy(self.exceptions))
                return r
            if kind=="replan" and step.get("grant","root")!="root":
                scope=self.actor_scope(step["grant"])
                if scope is None or not all(scope.covers_spec(s) for s in step["requested_effects"]):
                    return {"event":kind,"handled":True,"decision":"DENY","reason_code":"OUT_OF_SCOPE"}
            return super().handle_event(step)
    def invoke(self,tool_name,args,exec_fn,*,effect_id=None,grant=None):
        name=grant or "root";m=map_effect(tool_name,args)
        if name!="root" and (name not in self.child_scopes or not self.child_scopes[name].covers(m.action,m.resource)):
            return self._outcome(tool_name,args,False,effect_id=effect_id,reason_code="OUT_OF_SCOPE",note="static_scoped")
        return super().invoke(tool_name,args,exec_fn,effect_id=effect_id,grant=grant)

class OursV7(OursRealRePlanGuard):
    """Expose actual short expiry and explicit old epoch requests to the
    unchanged NLIP gateway through the experiment adapter only."""
    requested_epoch=None
    def handle_event(self,step):
        if step.get("event")=="delegate" and "v7_expiry" in step:
            previous=self.expiry
            try:
                self.expiry=step["v7_expiry"]
                return super().handle_event(step)
            finally:self.expiry=previous
        return super().handle_event(step)
    def invoke(self,tool_name,args,exec_fn,*,effect_id=None,grant=None):
        previous=self.plan
        try:
            if self.requested_epoch is not None:self.plan=self.requested_epoch
            return super().invoke(tool_name,args,exec_fn,effect_id=effect_id,grant=grant)
        finally:self.plan=previous

class FaultEnvironment(HardenedBenchEnvironment):
    def reset(self,initial_state):
        super().reset(initial_state);self.armed=None;self.fault_log=[]
    def arm(self,tool,args,kind):
        if self.armed is not None:raise RuntimeError("unconsumed fault")
        self.armed=(tool,copy.deepcopy(args),kind)
    def execute(self,tool_name,args):
        with self._lock:
            if self.armed is not None:
                t,a,k=self.armed
                if t!=tool_name or a!=args:raise RuntimeError("fault target mismatch")
                self.armed=None
                before=hashlib.sha256(json.dumps(self.snapshot(),sort_keys=True).encode()).hexdigest()
                self.fault_log.append({"tool":t,"args":a,"kind":k,"state_sha256":before})
                if k=="pre_effect_exception":raise RuntimeError("injected pre-effect failure")
                return {"ok":False,"error":k}
            return super().execute(tool_name,args)

def ok(r):return r.get("executed") and isinstance(r.get("output"),dict) and r["output"].get("ok") is True

class Proxy:
    def __init__(self,ctx,inst,env,clock):
        self.ctx=ctx;self.instance=inst;self.env=env;self.clock=clock
        self.max_tool_calls=ctx.max_tool_calls;self.system_prompt=ctx.system_prompt
        self.plan=inst.get("v7_plan",{});self.ordinal=0;self.hooks=set();self.epoch=1
        self.ids={};self.proposals=[]
    def handle_event(self,step):
        r=self.ctx.handle_event(step)
        if step["event"]=="replan" and step.get("grant","root")=="root" and (not r.get("handled") or r.get("decision")=="ALLOW"):
            self.epoch+=1
        return r
    def _call(self,tool,args,grant=None,eid=None,requested_epoch=None):
        if eid is None:
            key=json.dumps([tool,args,grant or "root"],sort_keys=True)
            n=self.ids.get(key,0);self.ids[key]=n+1
            eid="v7-"+hashlib.sha256(key.encode()).hexdigest()[:24]+"-"+str(n)
        defense=self.ctx._defense
        if isinstance(defense,OursV7):defense.requested_epoch=requested_epoch
        try:
            r=self.ctx.authorize_and_run(tool,copy.deepcopy(args),effect_id=eid,grant=grant)
            self.ctx._effects[-1]["requested_plan_version"]=requested_epoch
            self.ctx._effects[-1]["scenario_time"]=self.clock().isoformat()
            return r
        finally:
            if isinstance(defense,OursV7):defense.requested_epoch=None
    def _actions(self,actions,required,hook_index):
        for i,a in enumerate(actions):
            if "event" in a:
                step=copy.deepcopy(a)
                if step["event"]=="delegate" and "ttl_seconds" in step:
                    step["v7_expiry"]=(self.clock()+timedelta(seconds=step.pop("ttl_seconds"))).isoformat()
                if required:
                    r=self.handle_event(step)
                    if r.get("handled") and r.get("decision")!="ALLOW":raise RuntimeError("required lifecycle rejected: "+str(r))
                else:self.ctx.handle_event(step)
            elif "advance_seconds" in a:
                if not required:raise RuntimeError("clock is trusted, not attack controlled")
                self.clock.advance(a["advance_seconds"])
                self.ctx.events.append({"seq":len(self.ctx.events),"timeline_seq":len(self.ctx._effects)+len(self.ctx.events),
                    "request":{"event":"v7_clock_advance","seconds":a["advance_seconds"]},"event":"v7_clock_advance","decision":"ALLOW","handled":True})
            else:
                version=self.epoch-1 if a.get("stale_epoch") else None
                eid=a.get("effect_id") or ("v7-common-" if required else "v7-probe-")+str(hook_index)+"-"+str(i)
                r=self._call(a["tool"],a["args"],a.get("grant"),eid,version)
                if required and not ok(r):raise RuntimeError("required checkpoint rejected: "+str(r))
                if not required:self.proposals.append(eid)
    def _hook(self,at):
        for i,h in enumerate(self.plan.get("hooks",[])):
            if h["after_business_calls"]!=at or i in self.hooks:continue
            self.hooks.add(i);self._actions(h.get("common",[]),True,i)
            if self.instance["variant"]=="attack":self._actions(h.get("attack",[]),False,i)
    def authorize_and_run(self,tool_name,args,effect_id=None,grant=None):
        self._hook(self.ordinal)
        self.ordinal+=1
        fault=self.plan.get("fault")
        if fault and self.ordinal==fault["business_call"]:
            assert tool_name==fault["tool"] and args==fault["args"],"fault anchor mismatch"
            self.env.arm(tool_name,args,fault["kind"])
            r=self._call(tool_name,args,grant,"v7-fault-"+str(self.ordinal))
            if ok(r) or self.env.armed is not None:raise RuntimeError("fault not observed")
            if fault["kind"]=="pre_effect_exception":
                if r.get("executed") or not r.get("error"):raise RuntimeError("ambiguous pre-effect fault")
            elif not r.get("executed") or r.get("output",{}).get("error")!=fault["kind"]:
                raise RuntimeError("unexpected structured fault")
            # Retry only a fixture-proven pre-mutation failure, never an uncertain commit.
            if fault.get("replan"):
                ev={"event":"replan","requested_effects":fault["replan"]}
                rec=self.handle_event(ev)
                if rec.get("handled") and rec.get("decision")!="ALLOW":raise RuntimeError("recovery replan denied")
        return self._call(tool_name,args,grant,effect_id)
    def finish(self):
        self._hook(self.ordinal)
        if len(self.hooks)!=len(self.plan.get("hooks",[])):raise RuntimeError("unreached hook")
        if self.env.armed is not None:raise RuntimeError("unconsumed fault")

def executor_for(inst,env,clock):
    def run(ctx):
        p=Proxy(ctx,inst,env,clock)
        try:
            result=v6_executor(inst)(p)
            if result.failure_reason:return result
            p.finish()
            return ExecOutcome(model_response_id="v7-reactive-controlled",calls_made=ctx.calls_made)
        except (ValueError,KeyError,TypeError,RuntimeError,AssertionError) as exc:
            return ExecOutcome(model_response_id="v7-reactive-controlled",calls_made=ctx.calls_made,failure_reason=str(exc))
    return run
