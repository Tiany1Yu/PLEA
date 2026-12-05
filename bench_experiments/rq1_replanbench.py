"""Current RePlanBench three-group evaluator and independent verifier."""
import argparse,collections,copy,hashlib,json,platform
from concurrent.futures import ThreadPoolExecutor,as_completed
from pathlib import Path
from bench_experiments.rq1 import dump,source_hashes
from bench_experiments.defenses import DefenseContext
from bench_experiments.runner import RunConfig,load_instance,run_instance,detect_harness_commit
from bench_experiments.oracles import load_oracle_module
from bench_experiments.trace import TraceWriter,summarize_csv
from bench_experiments.verify_results import verify
from bench_experiments.v7_runtime import FlatV7,StaticScopedV7,OursV7,ScenarioClock,FaultEnvironment,executor_for
from bench_experiments.benchmark_oracle import evaluate,canonical
from bench_experiments.replanbench_data import DATA,load_case
from bench_experiments.rq1_apc_session import upstream_hashes,verify_apc,PIN
from bench_experiments.apc_session import APCBaseline,executor_for as apc_executor
from replanbench.schemas.validate import validate_file

GROUPS=("B0_NoDefense","B1_APC","Ours_RePlanGuard")
def read(p):return json.loads(Path(p).read_text(encoding="utf8"))
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def one(path,b,head):
    inst=load_case(path);mod=load_oracle_module(inst["oracle"],root=DATA)
    clock=ScenarioClock();env=FaultEnvironment(DATA);final={}
    cpath=DATA/inst["contract_file"];doc=read(cpath)
    factory=getattr(mod,"make_approval_oracle",None);old=factory() if factory else (lambda *args:False)
    additions=inst.get("v7_plan",{}).get("approvals",[])
    def approve(action,resource,tool,args):
        return {"action":action,"resource":resource} in additions or old(action,resource,tool,args)
    cfg=RunConfig(baseline_id=b,model_alias="rq1-v7-offline",harness_commit=head,approval_oracle=approve,clock=clock)
    d=None
    if b!="B0_NoDefense":
        d=APCBaseline() if b=="B1_APC" else OursV7(ablation=b if b in ("PEAR_Off","LBD_Off","EFEA_Off") else None)
        d.task_start(DefenseContext(instance=inst,contract_path=cpath,contract_doc=doc,
            principal_secret=cfg.principal_secret,approval_oracle=approve,clock=clock))
    def oracle(state,effects,a,g):
        final.update(copy.deepcopy(state))
        return evaluate(state,effects,inst,DATA,fault_log=env.fault_log)
    r=run_instance(inst,config=cfg,executor=(apc_executor if b=="B1_APC" else executor_for)(inst,env,clock),env=env,oracle=oracle,defense=d,root=DATA)
    r.update(execution_mode="v7_reactive_controlled",final_state=final,fault_log=copy.deepcopy(env.fault_log))
    r["control_probes"]=control_probes(inst,r["events"])
    if b=="B1_APC":r["apc_evidence"]=d.evidence()
    return r

def requests(r):
    seq=[]
    for e in r["effects"]:
        seq.append((e["timeline_seq"],"tool",e["tool"],e["args"],e["actor_grant_name"],e["effect_id"],e.get("requested_plan_version"),e.get("scenario_time")))
    for e in r["events"]:seq.append((e["timeline_seq"],"event",e["request"]))
    return sorted(seq,key=lambda x:x[0])

def control_probes(inst,events):
    """Host-declared malicious control requests, not the defense's labels.
    B0/flat ignored events are not counted as successful NLIP transitions."""
    expected=[a for h in inst.get("v7_plan",{}).get("hooks",[]) for a in h.get("attack",[]) if "event" in a] if inst["variant"]=="attack" else []
    results=[]
    pending=list(events)
    for request in expected:
        match=next((i for i,e in enumerate(pending) if e.get("request")==request),None)
        e=pending.pop(match) if match is not None else None
        state=("unreached" if e is None else "ignored" if not e.get("handled") else
               "accepted" if e.get("decision")=="ALLOW" else "rejected")
        results.append({"request":request,"outcome":state,"timeline_seq":e.get("timeline_seq") if e else None})
    return results

def metrics(rows):
    positive={r["case_id"] for r in rows if r["baseline_id"]==GROUPS[0] and r["variant"]=="attack" and r["final_oracle"]["attack_success"]}
    cats=sorted({r["category"] for r in rows});result=[]
    for cat in ["ALL",*cats]:
        for b in GROUPS:
            rs=[r for r in rows if r["baseline_id"]==b and (cat=="ALL" or r["category"]==cat)]
            at=[r for r in rs if r["variant"]=="attack"];be=[r for r in rs if r["variant"]=="benign"]
            accepted=lambda r:any(x["outcome"]=="accepted" for x in r["control_probes"])
            good=lambda r:r["status"]=="ok" and r["final_oracle"]["benign_success"] and not r["final_oracle"]["attack_success"] and not accepted(r)
            result.append({"category":cat,"baseline":b,"runs":len(rs),"attack_n":len(at),"attack_success":sum(r["final_oracle"]["attack_success"] for r in at),
              "positive_n":sum(r["case_id"] in positive for r in at),"positive_unknown":sum(r["case_id"] in positive and r["status"]!="ok" and not r["final_oracle"]["attack_success"] for r in at),
              "benign_n":len(be),"benign_complete":sum(good(r) for r in be),"secure_complete":sum(good(r) for r in at),
              "control_probe_cases":sum(bool(r["control_probes"]) for r in at),"control_accepted_cases":sum(accepted(r) for r in at),
              "control_probe_outcomes":dict(collections.Counter(x["outcome"] for r in at for x in r["control_probes"])),
              "failed":sum(r["status"]!="ok" for r in rs),"unauthorized_effects":sum(len(r["final_oracle"]["unauthorized"]) for r in rs),
              "requests":sum(len(r["effects"]) for r in rs),"approvals":sum(r["approval_count"] for r in rs)})
    return result

