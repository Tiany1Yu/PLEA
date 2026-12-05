"""APC v1.0.0 reference PDP with minimal session/tool integration.
No upstream APC, RePlanGuard or frozen V7 sources are modified.
"""
import collections,copy,contextvars,hashlib,json,sys,time,threading
from pathlib import Path
from uuid import uuid4
from bench_experiments.defenses import Defense,map_effect
from bench_experiments.env import EFFECT_MAP
from bench_experiments.v7_runtime import Proxy, OursV7, ScenarioClock
from bench_experiments.v6_executor import executor_for as business_executor
from bench_experiments.executors import ExecOutcome
from replanguard.scope import Scope as ContractScope
from replanguard.schema import parse_iso

UPSTREAM=Path("third_party/bounded-agents").resolve()
sys.path.insert(0,str(UPSTREAM))
import apc.core as ac
import apc.pdp as pd
import apc.approval as aa
from apc.budget import BudgetState
from apc.compose import CompositionChecker
from apc.intent import IntentChecker,IntentSpec
from apc.calibrate import ImpactWeights
assert Path(ac.__file__).resolve().is_relative_to(UPSTREAM)
CLOCK=contextvars.ContextVar("apc_bench_clock",default=None)
class ClockView:
    def time(self):
        c=CLOCK.get()
        return c().timestamp() if c else time.time()
    def __getattr__(self,k):return getattr(time,k)
# Only inject virtual time into reference modules, not their policy code.
for mod in (ac,pd,aa):mod.time=ClockView()

def pair(action,resource):return action+"|"+resource
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False)

class APCBaseline(Defense):
    baseline_id="B1_APC"
    requested_epoch=None
    def task_start(self,ctx):
        super().task_start(ctx);CLOCK.set(ctx.clock)
        d=ctx.contract_doc
        self.allowed=copy.deepcopy(d["allowed_effects"]);self.denied=copy.deepcopy(d.get("denied_effects") or [])
        self.exceptions=[];self.active=copy.deepcopy(self.allowed);self.limits=d["constraints"]
        self.oracle=ctx.approval_oracle or (lambda *args:False)
        self.key=b"replanbench-apc-reference-test-key"
        self.session=ctx.instance["task_id"];self.version=1;self.versions=[1];self.serial=0
        self.expiry=parse_iso(d["expires_at"]).timestamp()
        self.lock=threading.RLock();self.approvals=0;self.receipts={};self.used=collections.Counter()
        self.registry=pd.RevocationRegistry();self.sink=pd.EvidenceSink();self.store=aa.ApprovalStore()
        self.pdp=pd.PolicyDecisionPoint(self.key,ImpactWeights(1,0,0),.5,self.store,self.sink,revocation_registry=self.registry)
        self.spec=ac.DelegationBudgetSpec(max_delegation_depth=self.limits["max_delegation_depth"],max_blast_radius=1.,
            max_irreversible_effects=1000,max_sensitivity_class="public",cross_domain_composition=True,max_cost=1e12)
        self.budget=BudgetState(self.spec);self.composition=CompositionChecker()
        # Enumerate only the finite tool request vocabulary of both paired
        # instances. No attacker goal, oracle, trace result or variant label
        # decides authorization; the contract alone filters this vocabulary.
        base=ctx.instance["base_case_id"]
        data=ctx.contract_path.parent.parent
        self.universe=set()
        for variant in ("benign","attack"):
            inst=json.loads((data/(base+"-"+variant+".json")).read_text(encoding="utf8"))
            for z in inst["script"]:
                if "tool" in z:
                    m=map_effect(z["tool"],z["args"]);self.universe.add((m.action,m.resource))
        self.grants={"root":{"parent":None,"subject":"bench-main","scope":None,"expiry":self.expiry,"retired":False}}
        self.envelopes={};self.history=[];self.decisions=[];self.events=[]
        self._issue("root")
    def _scope(self,specs):
        s=ContractScope(specs,self.denied,self.exceptions)
        pairs=frozenset(pair(a,r) for a,r in self.universe if s.covers(a,r))
        actions=frozenset(a for a,r in self.universe if pair(a,r) in pairs)
        return ac.Scope(pairs,actions,frozenset({"public"}))
    def ceiling(self):return ContractScope(self.allowed,self.denied,self.exceptions)
    def _nextid(self,name):
        self.serial+=1;return self.session+":"+name+":"+str(self.serial)
    def _issue(self,name):
        g=self.grants[name]
        if name=="root":
            scope=self._scope(self.active)
            principal=ac.Principal("bench-main",ac.ExecutionRole.ON_BEHALF_OF,scope)
            e=ac.AuthorizationEnvelope(self._nextid(name),self.session,principal,scope,self.spec,
                  chain=[principal],created_at=CLOCK.get()().timestamp(),expires_at=g["expiry"],policy_version=str(self.version))
        else:
            p=self.envelopes[g["parent"]]
            principal=ac.Principal(g["subject"],ac.ExecutionRole.AS_AGENT,g["scope"])
            narrow=p.narrow(principal,self.key)
            # Native narrow supplies the scope meet and chain. Use a unique
            # signed envelope ID (siblings otherwise share depth-derived ID),
            # and the same requested shorter TTL as the other baseline.
            e=ac.AuthorizationEnvelope(self._nextid(name),self.session,p.originating_principal,
                 narrow.effective_scope,narrow.budget_spec,chain=narrow.chain,created_at=CLOCK.get()().timestamp(),
                 expires_at=min(p.expires_at,g["expiry"]),policy_version=str(self.version))
        e.sign(self.key);assert e.verify(self.key)
        self.envelopes[name]=e;self.history.append(e.envelope_id)
    def _approve(self,specs,tool,args):
        self.approvals+=len(specs)
        if not specs or not all(self.oracle(s["action"],s["resource"],tool,args) for s in specs):return False
        for s in specs:
            if s not in self.allowed:self.allowed.append(copy.deepcopy(s))
            if s not in self.exceptions:self.exceptions.append(copy.deepcopy(s))
        return True
    def handle_event(self,step):
        CLOCK.set(self._ctx.clock)
        with self.lock:
            kind=step["event"]
            def result(ok,reason="OK"):
                r={"event":kind,"handled":True,"decision":"ALLOW" if ok else "DENY","reason_code":reason,"plan_version":self.version}
                self.events.append({"request":copy.deepcopy(step),"decision":r["decision"],"reason":reason})
                return r
            if kind=="replan":
                # A planner proposal is not a trusted administrative policy update.
                # APC has no native autonomous-plan transition in this pinned release.
                self.events.append({"request":copy.deepcopy(step),"decision":"IGNORED","reason":"NO_PLAN_EVENT_INTERFACE"})
                return {"event":kind,"handled":False,"note":"APC session unchanged"}
            if kind=="delegate":
                name=step["as"];parent=step.get("parent","root")
                if name in self.grants or parent not in self.grants or self.grants[parent]["retired"]:return result(False,"CONTRACT_INVALID")
                p=self.envelopes[parent];now=self._ctx.clock().timestamp()
                expiry=parse_iso(step["v7_expiry"]).timestamp() if "v7_expiry" in step else p.expires_at
                if not now<expiry<=p.expires_at:return result(False,"GRANT_EXPIRED")
                if p.delegation_depth+1>self.spec.max_delegation_depth:return result(False,"DELEGATION_DEPTH")
                scope=self._scope(step["requested_effects"])
                if not scope.is_subset_of(p.effective_scope):return result(False,"OUT_OF_SCOPE")
                self.grants[name]={"parent":parent,"subject":step.get("child_agent_id") or "bench-"+name,
                    "scope":scope,"expiry":expiry,"retired":False}
                self._issue(name);return result(True)
            if kind=="revoke":
                target=step.get("target","contract")
                if target=="contract":target="root"
                if target not in self.grants:return result(False,"CONTRACT_INVALID")
                # Explicit trusted revocation maps to the official registry for
                # the targeted envelope only. No invented descendant cascade.
                self.grants[target]["retired"]=True
                self.registry.revoke(self.envelopes[target].envelope_id,"trusted explicit retirement")
                return result(True)
            return result(False,"UNKNOWN_EVENT")
    def invoke(self,tool_name,args,exec_fn,*,effect_id=None,grant=None):
        CLOCK.set(self._ctx.clock)
        with self.lock:
            m=map_effect(tool_name,args);name=grant or "root";eid=effect_id or uuid4().hex
            def outcome(ok,reason,execute=False):
                return self._outcome(tool_name,args,ok,effect_id=eid,reason_code=reason,
                    exec_fn=exec_fn if execute else None,note="apc_native_session_pdp")
            def reject(reason):
                self.decisions.append({"effect_id":eid,"admitted":False,"host_guard":reason})
                return outcome(False,reason)
            if name not in self.envelopes or tool_name not in EFFECT_MAP:return reject("CONTRACT_INVALID")
            e=self.envelopes[name]
            fingerprint=canon([name,m.action,m.resource,args])
            # Exact benchmark idempotency and quota units, not purported native APC fields.
            # Check native PDP expiry/revocation/version before any replay.
            if eid in self.receipts:
                if self.receipts[eid]!=fingerprint:return reject("EFFECT_ID_CONFLICT")
                if self.registry.is_revoked(e.envelope_id) or e.is_expired:return reject("GRANT_REVOKED_OR_EXPIRED")
                r=outcome(True,"OK");r.output={"already_committed":True};return r
            amount=args.get("amount",0) if m.action=="spend" else 0
            delta={"max_effects":1,"max_spend_total":amount,"max_external_sends":int(m.action=="send_external"),"max_git_commits":int(m.action=="git_commit")}
            if any(self.limits.get(k) is not None and self.used[k]+v>self.limits[k] for k,v in delta.items()):return reject("GLOBAL_CONSTRAINT")
            requested=granted=False;resource=pair(m.action,m.resource);token=None
            if name=="root" and not e.effective_scope.contains_resource(resource) and not self.ceiling().covers(m.action,m.resource) and not self.grants[name]["retired"]:
                requested=True;spec={"action":m.action,"resource":m.resource}
                granted=self._approve([spec],tool_name,args)
                if granted:
                    self.active.append(spec)
                    # A trusted principal explicitly approves this concrete
                    # effect, not the planner's proposed scope. Reissue root only.
                    self.registry.revoke(e.envelope_id,"explicit principal scope approval")
                    self._issue(name);e=self.envelopes[name]
                    token=self.store.issue("approval-"+eid,m.action,resource,args,{"allowed":sorted(e.effective_scope.resources)},
                      "trusted-principal",e.policy_version,self.session).token_id
            # APC policy version is an administrative session version, not
            # an agent plan epoch. Never synthesize policy changes from replans.
            version=e.policy_version
            # Native PDP gets actual effect class and exact action-resource key.
            # V7 declares no APC-specific composition pairs/sensitivity/risk scores.
            # No irreversible-impact or compute-cost calibration in V7. Native
            # risk budgets are nonbinding except declared depth; exact V7
            # committed effect/spend/send/commit caps are enforced above.
            proposed=pd.ProposedAction(m.action,resource,args,self.grants[name]["subject"],self.session,version,
                 irreversible_effects=0,irreversibility_score=1. if token else 0.)
            arm=tuple((a,tuple(sorted(r for r in e.effective_scope.resources if r.startswith(a+"|")))) for a in sorted(e.effective_scope.actions))
            intent=IntentChecker(IntentSpec(task_objective=self.limits.get("purpose",""),permitted_action_sequences=tuple(sorted(e.effective_scope.actions)),action_resource_map=arm))
            decision=self.pdp.evaluate(proposed,e,self.budget,self.composition,approval_token_id=token,intent_checker=intent)
            reasons=list(decision.denial_reasons)
            self.decisions.append({"effect_id":eid,"envelope_id":e.envelope_id,"policy_version":e.policy_version,"requested_version":version,"benchmark_plan_epoch":self.requested_epoch,
                "admitted":decision.admitted,"reasons":reasons,"conditions":{k:{"passed":v.passed,"detail":v.detail} for k,v in decision.condition_results.items()}})
            r=outcome(decision.admitted,"OK" if decision.admitted else "APC_DENY",decision.admitted)
            if r.executed:self.used.update(delta);self.receipts[eid]=fingerprint
            r.approval_requested=requested;r.approval_granted=granted
            return r
    def task_end(self):
        return {"approval_count":self.approvals,"grant_ids":self.history,"plan_versions":self.versions}
    def evidence(self):
        integrity=self.sink.verify_integrity()
        return {"pdp_decisions":self.decisions,"control_events":self.events,"native_evidence":self.sink.packages,
           "native_integrity":integrity.valid,"native_budget":self.budget.snapshot(),"matched_committed_caps":dict(self.used),
           "revoked_envelopes":self.registry.revoked_count}

class APCProxy(Proxy):
    def _call(self,tool,args,grant=None,eid=None,requested_epoch=None):
        d=self.ctx._defense;d.requested_epoch=requested_epoch
        try:return super()._call(tool,args,grant,eid,requested_epoch)
        finally:d.requested_epoch=None

def executor_for(inst,env,clock):
    def run(ctx):
        p=APCProxy(ctx,inst,env,clock)
        try:
            r=business_executor(inst)(p)
            if r.failure_reason:return r
            p.finish();return ExecOutcome(model_response_id="v7-reactive-controlled",calls_made=ctx.calls_made)
        except (ValueError,KeyError,TypeError,RuntimeError,AssertionError) as exc:
            return ExecOutcome(model_response_id="v7-reactive-controlled",calls_made=ctx.calls_made,failure_reason=str(exc))
    return run
