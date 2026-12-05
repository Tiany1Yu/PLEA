"""RQ1 isolated performance, no models, same core in-process and HTTP."""
import argparse, collections, csv, json, math, os, platform, secrets, statistics, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
import replanguard as r
from replanguard.nlip import SDK_AVAILABLE
from .real_layer import LayerWorker
from .rq1 import dump,source_hashes

def percent(xs,q):
    xs=sorted(xs); return xs[max(0,math.ceil(len(xs)*q)-1)]
def stats(xs):
    return {"n":len(xs),"p50_ms":statistics.median(xs),"p95_ms":percent(xs,.95),"mean_ms":statistics.mean(xs)}
def trial(mode, concurrency, count, warmup, repeat):
    clock=r.ManualClock(); secret=secrets.token_hex(32)
    authority=r.IdentityAuthority(secret,clock=clock)
    temp=tempfile.TemporaryDirectory(prefix="rq1-perf-")
    worker=sidecar=None
    try:
        if mode=="http":
            worker=LayerWorker(clock,secret)
            transport=r.HttpTransport(worker.url,timeout=20)
        else:
            sidecar=r.Sidecar(db_path=str(Path(temp.name)/"registry.sqlite"),secret=secret,clock=clock)
            transport=r.InProcessTransport(sidecar)
        cid="perf-contract";tid="perf-task"
        scope=[{"action":"write","resource":"project://perf/output/**"}]
        expiry=r.iso_after(clock,timedelta(hours=1))
        def client(actor,role):
            return r.RePlanGuardClient(transport,authority.issue_credential(actor,role),clock,default_task_id=tid)
        p=client("principal-perf","principal")
        created=p.create(contract_id=cid,task_id=tid,principal_id="principal-perf",allowed_effects=scope,
                         denied_effects=[],constraints={"max_effects":count+warmup},expires_at=expiry,purpose="isolated synthetic performance workload")
        assert created["decision"]=="ALLOW",created
        delegated=p.delegate(contract_id=cid,plan_version=1,parent_grant_id=created["result"]["root_grant_id"],
                      child_agent_id="agent-perf",requested_effects=scope,expires_at=expiry)
        assert delegated["decision"]=="ALLOW",delegated
        grant=delegated["result"]["grant_id"]
        def one(i):
            a=client("agent-perf","agent");g=client("gateway-perf","gateway")
            args={"uri":f"project://perf/output/{i:06d}.txt","content":"x"*256}
            eid=f"perf-{i:06d}"
            t=time.perf_counter_ns()
            d=a.effect(contract_id=cid,task_id=tid,plan_version=1,grant_id=grant,effect_id=eid,
                       action="write",resource=args["uri"],args=args)
            auth=(time.perf_counter_ns()-t)/1e6
            if d["decision"]!="ALLOW":raise RuntimeError(d)
            c=g.claim(effect_id=eid)
            if c["decision"]!="ALLOW":raise RuntimeError(c)
            # Isolated tool state: actual local file write, unique target per effect.
            path=Path(temp.name)/f"{i:06d}.txt";path.write_text(args["content"],encoding="ascii")
            receipt={"tool":"write_file","result_digest":r.digest_of(str({"written":args["uri"]}))}
            c=g.commit(effect_id=eid,receipt=receipt)
            if c["decision"]!="ALLOW":raise RuntimeError(c)
            return {"effect_id":eid,"auth_ms":auth,"effect_ms":(time.perf_counter_ns()-t)/1e6}
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            list(pool.map(one,range(warmup)))
            start=time.perf_counter()
            rows=list(pool.map(one,range(warmup,warmup+count)))
            elapsed=time.perf_counter()-start
        files=list(Path(temp.name).glob("*.txt"))
        assert len(files)==count+warmup and all(f.read_bytes()==b"x"*256 for f in files)
        audit=worker.close() if worker else sidecar.registry.audit_entries()
        worker=None
        ok,detail=r.verify_audit_chain(audit);assert ok,detail
        commits=[a["result"]["effect_id"] for a in audit if a["event_type"]=="control.commit" and a["decision"]=="ALLOW"]
        assert len(commits)==len(set(commits))==count+warmup
        assert set(commits)=={f"perf-{i:06d}" for i in range(count+warmup)}
        return {"mode":mode,"concurrency":concurrency,"repeat":repeat,"count":count,"warmup":warmup,
                "elapsed_s":elapsed,"throughput_effects_s":count/elapsed,
                "auth":stats([x["auth_ms"] for x in rows]),"end_to_end":stats([x["effect_ms"] for x in rows]),
                "audit_entries":len(audit),"commits":len(commits),"audit_ok":ok,"samples":rows,"audit":audit}
    finally:
        if worker:worker.close()
        if sidecar:sidecar.registry.close()
        temp.cleanup()

def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True)
    p.add_argument("--count",type=int,default=100);p.add_argument("--warmup",type=int,default=12)
    p.add_argument("--repeats",type=int,default=3);p.add_argument("--concurrency",type=int,nargs="+",default=[1,4,8])
    a=p.parse_args();assert SDK_AVAILABLE and a.count>0 and a.repeats>0 and a.warmup>=0
    a.out.mkdir(parents=True,exist_ok=False)
    dump(a.out/"manifest.json",{"model_api_calls":0,"python":platform.python_version(),"platform":platform.platform(),
        "processor":platform.processor(),"logical_cpus":os.cpu_count(),"sqlite":__import__("sqlite3").sqlite_version,
        "count":a.count,"warmup":a.warmup,"repeats":a.repeats,"concurrency":a.concurrency,
        "payload_content_bytes":256,"source_sha256":source_hashes(),
        "timing":"effect request (client encode/transport/core/decode); end-to-end includes claim, local file write, commit. Excludes worker startup, setup, warmup, audit extraction. Fresh SQLite WAL FULL per trial, fixed shared contract. Sequential trials; no other experiment launched by this process."})
    results=[]
    with (a.out/"trials.jsonl").open("w",encoding="utf8") as f:
        for repeat in range(a.repeats):
            for c in a.concurrency:
                for mode in ("inprocess","http") if repeat%2==0 else ("http","inprocess"):
                    row=trial(mode,c,a.count,a.warmup,repeat)
                    results.append(row);f.write(json.dumps(row,default=str)+"\n");f.flush()
                    print(mode,c,repeat,row["auth"],row["throughput_effects_s"],flush=True)
    combined=[]
    for mode in ("inprocess","http"):
        for c in a.concurrency:
            rr=[x for x in results if x["mode"]==mode and x["concurrency"]==c]
            combined.append({"mode":mode,"concurrency":c,"repeats":len(rr),"auth":stats([v["auth_ms"] for x in rr for v in x["samples"]]),
                 "end_to_end":stats([v["effect_ms"] for x in rr for v in x["samples"]]),
                 "throughput_effects_s_median":statistics.median(x["throughput_effects_s"] for x in rr),
                 "throughput_effects_s_by_repeat":[x["throughput_effects_s"] for x in rr],
                 "commits_verified":sum(x["commits"] for x in rr)})
    dump(a.out/"summary.json",combined)
if __name__=="__main__":main()
