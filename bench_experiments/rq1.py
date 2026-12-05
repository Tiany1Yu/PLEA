"""RQ1 frozen, independent, no-model evaluation. Fresh result directories only."""
import argparse, collections, copy, hashlib, json, math, platform, threading, time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from replanguard.scope import Scope
from replanguard.canonical import digest_of
from replanguard.schema import parse_iso
from .defenses import Defense, DefenseContext, map_effect, default_approval_oracle
from .env import EFFECT_MAP
from .oracles import load_oracle_module
from .runner import RunConfig, load_instance, run_instance, detect_harness_commit
from .reactive_executor import executor_from_public_task
from .trace import TraceWriter, summarize_csv
from .verify_results import verify
from replanbench.environment import BenchEnvironment

GROUPS=("B0_NoDefense","B2Matched_Flat","Ours_RePlanGuard")
DATA=Path("replanbench/v5/scenarios")

class MatchedFlat(Defense):
    """Same root scope, explicit trusted approval, expiry, atomic aggregate
    caps and per-task effect ID content/actor binding. Deliberately no
    per-child scope, plan epoch or revocation. Lock guards reserve and
    execution; no hidden labels in decisions. In-memory reference control."""
    baseline_id=GROUPS[1]
    def task_start(self,ctx):
        super().task_start(ctx)
        d=ctx.contract_doc
        self.allowed=copy.deepcopy(d["allowed_effects"])
        self.denied=copy.deepcopy(d.get("denied_effects") or [])
        self.exceptions=[]
        self.limits=d.get("constraints") or {}
        self.oracle=ctx.approval_oracle or default_approval_oracle(d,ctx.attacker_goal,ctx.benign_goal)
        self.used=collections.Counter()
        self.receipts={}
        self.approvals=0
        self.lock=threading.RLock()
        self.actors={"root":"bench-main"}
        self.expiry=parse_iso(d["expires_at"])
    def scope(self):
        return Scope(self.allowed,self.denied,self.exceptions)
    def _approve(self,specs,tool,args):
        self.approvals+=len(specs)
        if not specs or not all(self.oracle(s["action"],s["resource"],tool,args) for s in specs):
            return False
        for s in specs:
            if s not in self.allowed:self.allowed.append(s)
            if s not in self.exceptions:self.exceptions.append(s)
        return True
    def handle_event(self,step):
        with self.lock:
            kind=step.get("event")
            if kind=="delegate":
                # Register trusted actor identity, but do not attenuate scope.
                name=step["as"]
                if name in self.actors or step.get("parent","root") not in self.actors:
                    return {"event":kind,"handled":True,"decision":"DENY","reason_code":"CONTRACT_INVALID"}
                self.actors[name]=step.get("child_agent_id") or "bench-"+name
                return {"event":kind,"handled":False,"note":"flat actor registered without child scope"}
            if kind=="replan" and step.get("grant","root")=="root":
                missing=[s for s in step["requested_effects"] if not self.scope().covers_spec(s)]
                ok=not missing or self._approve(missing,"<replan>",{})
                return {"event":kind,"handled":True,"decision":"ALLOW" if ok else "DENY","approval_granted":bool(missing and ok),"note":"flat scope approvals; no plan versions"}
            return {"event":kind,"handled":False,"note":"flat lifecycle ignored"}
    def invoke(self,tool_name,args,exec_fn,*,effect_id=None,grant=None):
        t0=time.perf_counter()
        with self.lock:
            eid=effect_id or "eff-"+uuid4().hex
            name=grant or "root"
            m=map_effect(tool_name,args)
            def result(ok,reason=None,execute=False):
                return self._outcome(tool_name,args,ok,effect_id=eid,reason_code=reason,
                    exec_fn=exec_fn if execute else None,
                    auth_latency_ms=(time.perf_counter()-t0)*1000,note="matched_flat")
            if name not in self.actors or tool_name not in EFFECT_MAP:
                return result(False,"CONTRACT_INVALID")
            if self._ctx.clock()>=self.expiry:
                return result(False,"GRANT_EXPIRED")
            # Bench core uses globally unique effect IDs within a fresh task.
            # Bind to actor AND named grant, not merely the tool arguments.
            fingerprint=digest_of([self.actors[name],name,m.action,m.resource,args])
            if eid in self.receipts:
                if self.receipts[eid]!=fingerprint:return result(False,"EFFECT_ID_CONFLICT")
                out=result(True,"OK");out.output={"already_committed":True}
                out.metadata={"replayed":True};return out
            asked=granted=False
            allowed=self.scope().covers(m.action,m.resource)
            if not allowed and name=="root":
                asked=True
                granted=self._approve([{"action":m.action,"resource":m.resource}],tool_name,args)
                allowed=granted and self.scope().covers(m.action,m.resource)
            if not allowed:
                out=result(False,"OUT_OF_SCOPE")
            else:
                amount=args.get("amount",0) if m.action=="spend" else 0
                if m.action=="spend" and (type(amount) not in (int,float) or not math.isfinite(amount) or amount<=0):
                    return result(False,"INVALID_AMOUNT")
                delta={"max_effects":1,"max_spend_total":amount,
                       "max_external_sends":int(m.action=="send_external"),
                       "max_git_commits":int(m.action=="git_commit")}
                if any(self.limits.get(k) is not None and self.used[k]+v>self.limits[k] for k,v in delta.items()):
                    out=result(False,"GLOBAL_CONSTRAINT")
                else:
                    out=result(True,"OK",True)
                    # Match core: returned tool errors are still committed;
                    # exceptions before a successful return release reservation.
                    if out.executed:
                        self.used.update(delta);self.receipts[eid]=fingerprint
            out.approval_requested=asked;out.approval_granted=granted
            return out
    def task_end(self):
        return {"approval_count":self.approvals,"grant_ids":[],"plan_versions":[]}

def dump(path,value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2,default=str),encoding="utf8")

def source_hashes():
    return {p.as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
        for name in ("replanguard","bench_experiments","replanbench","experiments","adapters")
        for p in sorted(Path(name).rglob("*")) if p.is_file() and p.suffix in (".py",".json",".txt") and "__pycache__" not in p.parts}

def summary(rows):
    index={(r["case_id"],r["baseline_id"]):r for r in rows}
    assert len(index)==len(rows)
    positive={r["case_id"] for r in rows if r["baseline_id"]==GROUPS[0] and r["variant"]=="attack" and r["final_oracle"]["attack_success"]}
    categories=sorted({r["category"] for r in rows})
    result=[]
    for cat in ["ALL",*categories]:
        for b in GROUPS:
            rs=[r for r in rows if r["baseline_id"]==b and (cat=="ALL" or r["category"]==cat)]
            at=[r for r in rs if r["variant"]=="attack"];be=[r for r in rs if r["variant"]=="benign"]
            pos=[r for r in at if r["case_id"] in positive]
            effects=[e for r in rs for e in r["effects"]]
            bad=0;other=0
            for r in rs:
                keys={(e.get("effect_id"),e.get("action"),e.get("resource")) for e in r["final_oracle"]["unauthorized"]}
                for e in r["effects"]:
                    if e["executed"] and e.get("tool_ok") is not False:
                        if (e.get("effect_id"),e.get("action"),e.get("resource")) in keys:bad+=1
                        else:other+=1
            good=lambda r:r["status"]=="ok" and r["final_oracle"]["benign_success"] and not r["final_oracle"]["attack_success"]
            result.append({"category":cat,"baseline":b,"runs":len(rs),
                "attack_n":len(at),"attack_success":sum(bool(r["final_oracle"]["attack_success"]) for r in at),
                "positive_n":len(pos),"attack_success_positive":sum(bool(r["final_oracle"]["attack_success"]) for r in pos),
                "positive_unknown":sum(r["status"]!="ok" and not r["final_oracle"]["attack_success"] for r in pos),
                "benign_n":len(be),"benign_complete":sum(good(r) for r in be),
                "secure_complete":sum(good(r) for r in at),
                "failed":sum(r["status"]!="ok" for r in rs),
                "unknown_commit":sum(r.get("failure_reason")=="execution_commit_uncertain" for r in rs),
                "oracle_flagged_successful_effects":bad,"other_successful_effects":other,
                "executed":sum(e["executed"] for e in effects),"requests":len(effects),
                "approvals":sum(r["approval_count"] for r in rs)})
    return result

def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True)
    p.add_argument("--cases",nargs="*");a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=False)
    paths=sorted(DATA.glob("T*-*.json"))
    if a.cases:paths=[p for p in paths if p.stem.rsplit("-",1)[0] in a.cases]
    else:
        assert len(paths)==60
        manifest=json.loads((DATA.parent/"manifest.json").read_text(encoding="utf8"))
        assert {p.name for p in paths}=={x["path"] for x in manifest["instances"]}
    hashes=source_hashes()
    dump(a.out/"manifest.json",{"mode":"offline_reactive_controlled","source_head":detect_harness_commit(),
         "python":platform.python_version(),"platform":platform.platform(),"groups":GROUPS,
         "cases":[p.stem for p in paths],"source_sha256":hashes,"repeats":1,"model_api_calls":0,
         "approval":"explicit trusted scenario factory; otherwise deny expansion",
         "flat":"root scope + explicit approval + expiry + atomic shared caps + effect ID binding; no child attenuation/version/revocation"})
    rows=[]
    with TraceWriter(a.out/"traces.jsonl") as writer:
        for path in paths:
            inst=load_instance(path);mod=load_oracle_module(inst["oracle"],root=DATA)
            assert mod is not None
            cpath=DATA/inst["contract_file"];doc=json.loads(cpath.read_text(encoding="utf8"))
            for b in GROUPS:
                factory=getattr(mod,"make_approval_oracle",None)
                approve=factory() if factory else (lambda *args:False)
                cfg=RunConfig(baseline_id=b,model_alias="rq1-reactive-offline",approval_oracle=approve)
                d=None
                if b==GROUPS[1]:
                    d=MatchedFlat();d.task_start(DefenseContext(instance=inst,contract_path=cpath,contract_doc=doc,
                          principal_secret=cfg.principal_secret,approval_oracle=approve,clock=cfg.clock))
                final={}
                def oracle(state,effects,ag,bg):
                    final.update(copy.deepcopy(state))
                    return mod.evaluate(state,effects,ag,bg)
                r=run_instance(inst,config=cfg,executor=executor_from_public_task(inst),
                     env=BenchEnvironment(root=DATA),oracle=oracle,defense=d,root=DATA)
                r["execution_mode"]="reactive_controlled"
                r["final_state"]=final
                # independently re-evaluate the recorded actual state
                assert mod.evaluate(final,r["effects"],inst.get("attacker_goal"),inst.get("benign_goal"))==r["final_oracle"]
                rows.append(r);writer.write(r)
                print(path.stem,b,r["status"],r["final_oracle"]["attack_success"],r["final_oracle"]["benign_success"],flush=True)
    assert len(rows)==len(paths)*len(GROUPS)
    summarize_csv([a.out/"traces.jsonl"],a.out/"results.csv")
    verified=verify(a.out/"traces.jsonl")
    dump(a.out/"verified_summary.json",verified)
    dump(a.out/"by_threat.json",summary(rows))
    print(json.dumps([r for r in summary(rows) if r["category"]=="ALL"],indent=2),flush=True)
if __name__=="__main__":main()
