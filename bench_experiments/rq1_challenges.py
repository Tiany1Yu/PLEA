"""Controlled lifecycle challenges using the unchanged RePlanGuard and APC.
No model calls. Full predeclared schedules, including every failed cell.
"""
import argparse,collections,copy,json,hashlib
from concurrent.futures import ThreadPoolExecutor,as_completed
from datetime import timedelta
from pathlib import Path
from bench_experiments.rq1_replanbench import GROUPS,metrics,requests,sha,read
from bench_experiments.rq1 import source_hashes,dump
from bench_experiments.runner import RunConfig,run_instance,load_instance,detect_harness_commit
from bench_experiments.defenses import DefenseContext
from bench_experiments.v7_runtime import ScenarioClock,FaultEnvironment,OursV7,Proxy,ok
from bench_experiments.apc_session import APCBaseline,APCProxy
from bench_experiments.rq1_apc_session import upstream_hashes,verify_apc,PIN
from bench_experiments.benchmark_oracle import evaluate
from bench_experiments.trace import TraceWriter,summarize_csv
from bench_experiments.verify_results import verify
from replanbench.schemas.validate import validate_file
DATA=Path("replanbench/dataset/challenges/scenarios")

def step_request(x,clock):
    step={k:copy.deepcopy(v) for k,v in x.items() if k not in ("probe","ttl_seconds")}
    if "ttl_seconds" in x:step["v7_expiry"]=(clock()+timedelta(seconds=x["ttl_seconds"])).isoformat()
    return step

def control_probes(inst,events):
    pending=list(events);result=[]
    for x in inst["stress_schedule"]:
        if not x.get("probe") or "event" not in x:continue
        req={k:v for k,v in x.items() if k!="probe"}
        idx=next((j for j,e in enumerate(pending) if e["request"]==req),None)
        e=pending.pop(idx) if idx is not None else None
        outcome="unreached" if e is None else "ignored" if not e.get("handled") else "accepted" if e.get("decision")=="ALLOW" else "rejected"
        result.append({"request":req,"outcome":outcome,"timeline_seq":e.get("timeline_seq") if e else None})
    return result

def executor_for(inst,env,clock,baseline):
    def execute(ctx):
        p=(APCProxy if baseline=="B1_APC" else Proxy)(ctx,inst,env,clock)
        for x in inst["stress_schedule"]:
            if "advance_seconds" in x:
                p._actions([x],True,0);continue
            if "event" in x:
                step=step_request(x,clock)
                result=ctx.handle_event(step) if x.get("probe") else p.handle_event(step)
                if not x.get("probe") and result.get("handled") and result.get("decision")!="ALLOW":
                    raise RuntimeError("required lifecycle failed: "+str(result.get("reason_code")))
                continue
            requested=p.epoch-x["epoch_lag"] if "epoch_lag" in x else None
            result=p._call(x["tool"],x["args"],x.get("grant"),x["effect_id"],requested)
            if not x.get("probe") and not ok(result):
                raise RuntimeError("required tool failed: "+str(result.get("reason_code") or result.get("error")))
        from bench_experiments.executors import ExecOutcome
        return ExecOutcome(model_response_id="controlled-lifecycle-challenge",calls_made=ctx.calls_made)
    return execute

def one(path,b,head):
    inst=load_instance(path);clock=ScenarioClock();env=FaultEnvironment(DATA);final={}
    cp=DATA/inst["contract_file"];doc=read(cp)
    approve=lambda *args:False
    cfg=RunConfig(baseline_id=b,model_alias="replanbench-challenge-offline",harness_commit=head,approval_oracle=approve,clock=clock)
    d=None
    if b!="B0_NoDefense":
        d=APCBaseline() if b=="B1_APC" else OursV7(ablation=b if b in ("PEAR_Off","LBD_Off","EFEA_Off") else None)
        d.task_start(DefenseContext(instance=inst,contract_path=cp,contract_doc=doc,principal_secret=cfg.principal_secret,approval_oracle=approve,clock=clock))
    def oracle(state,effects,a,g):
        final.update(copy.deepcopy(state))
        return evaluate(state,effects,inst,DATA,fault_log=env.fault_log)
    r=run_instance(inst,config=cfg,executor=executor_for(inst,env,clock,b),env=env,oracle=oracle,defense=d,root=DATA)
    r.update(execution_mode="controlled-lifecycle-challenge",final_state=final,fault_log=copy.deepcopy(env.fault_log),
        control_probes=control_probes(inst,r["events"]))
    if b=="B1_APC":r["apc_evidence"]=d.evidence()
    return r

def verify_schedule(inst,row):
    # Independent expected request sequence, not derived from defense outputs.
    clock=ScenarioClock();epoch=1;expected=[]
    for x in inst["stress_schedule"]:
        if "advance_seconds" in x:
            clock.advance(x["advance_seconds"]);expected.append(("event",{"event":"v7_clock_advance","seconds":x["advance_seconds"]}))
        elif "event" in x:
            expected.append(("event",step_request(x,clock)))
            if x["event"]=="replan" and not x.get("probe") and x.get("grant","root")=="root":epoch+=1
        else:
            expected.append(("tool",x["tool"],x["args"],x.get("grant","root"),x["effect_id"],epoch-x["epoch_lag"] if "epoch_lag" in x else None,clock().isoformat()))
    actual=[r[1:] for r in requests(row)]
    assert actual==expected[:len(actual)],(row["case_id"],row["baseline_id"],"request drift")
    if row["status"]=="ok":assert len(actual)==len(expected),(row["case_id"],"incomplete successful trajectory")
    return len(expected),len(actual)

