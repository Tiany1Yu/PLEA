"""Matched synthetic perf workload: same NLIP codec, loopback server, payload,
3 roundtrips, actual local write. B0 no-op; Flat in-memory matched policy; Ours
persistent core. HTTP same-process for all three (not prior cross-process test).
"""
import argparse, json, os, platform, secrets, statistics, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
import replanguard as r
from replanguard import schema as sc
from replanguard.nlip import decode_message,encode_decision,SDK_AVAILABLE
from replanguard.scope import Scope
from .rq1 import dump,source_hashes
from .rq1_perf import stats

GROUPS=("B0","Flat","Ours")
class Control:
    """Only for fixed valid performance workload, not a deployable authority."""
    def __init__(self,group,authority,clock,scope,cap,expiry):
        self.group=group;self.authority=authority;self.clock=clock
        self.scope=Scope(scope,[]);self.cap=cap;self.expiry=sc.parse_iso(expiry)
        self.lock=threading.RLock();self.states={};self.committed=[]
    def handle_bytes(self,data):
        env=decode_message(data);event=env["event_type"];p=env["payload"]
        # B0 matches three wire exchanges but does no enforcement.
        if self.group=="B0":
            return encode_decision({"decision":"ALLOW","reason_code":"OK","contract_version":1,"plan_version":1,"audit_id":""})
        sc.validate_payload(event,p)
        ident=self.authority.verify_credential(env["auth"])
        eid=p["effect_id"]
        with self.lock:
            if event==sc.EVENT_EFFECT:
                ok=(ident.role=="agent" and ident.subject=="agent-perf" and p["contract_id"]=="perf-contract" and p["task_id"]=="perf-task" and self.clock.now()<self.expiry and self.scope.covers(p["action"],p["resource"]) and r.digest_of(p["args"])==p["args_digest"] and eid not in self.states and len(self.states)<self.cap)
                if ok:self.states[eid]=("decided",p["args_digest"],ident.subject)
            elif event in (sc.CONTROL_CLAIM,sc.CONTROL_COMMIT):
                old=self.states.get(eid)
                expected="decided" if event==sc.CONTROL_CLAIM else "executing"
                ok=ident.role=="gateway" and ident.subject=="gateway-perf" and p["task_id"]=="perf-task" and old is not None and old[0]==expected
                if ok:
                    self.states[eid]=("executing" if event==sc.CONTROL_CLAIM else "committed",*old[1:])
                    if event==sc.CONTROL_COMMIT:self.committed.append(eid)
            else:ok=False
        return encode_decision({"decision":"ALLOW" if ok else "DENY","reason_code":"OK" if ok else "CONTRACT_INVALID","contract_version":1,"plan_version":1,"audit_id":""})

def trial(group,mode,c,count,warmup,repeat):
    clock=r.ManualClock();secret=secrets.token_hex(32);auth=r.IdentityAuthority(secret,clock=clock)
    with tempfile.TemporaryDirectory(prefix="rq1-matched-perf-") as d:
        root=Path(d);cid="perf-contract";tid="perf-task";scope=[{"action":"write","resource":"project://perf/output/**"}]
        expiry=r.iso_after(clock,timedelta(hours=1));server=None;core=None
        if group=="Ours":
            core=r.Sidecar(db_path=str(root/"registry.sqlite"),secret=secret,clock=clock);endpoint=core
        else:endpoint=Control(group,auth,clock,scope,count+warmup,expiry)
        try:
            if mode=="http":server=r.HttpSidecarServer(endpoint).start();trans=r.HttpTransport(server.url,timeout=20)
            else:trans=r.InProcessTransport(endpoint)
            def client(name,role):
                return r.RePlanGuardClient(trans,auth.issue_credential(name,role),clock,default_task_id=tid)
            grant="perf-grant"
            if core:
                p=client("principal-perf","principal")
                x=p.create(contract_id=cid,task_id=tid,principal_id="principal-perf",allowed_effects=scope,denied_effects=[],constraints={"max_effects":count+warmup},expires_at=expiry,purpose="matched performance workload")
                assert x["decision"]=="ALLOW",x
                x=p.delegate(contract_id=cid,plan_version=1,parent_grant_id=x["result"]["root_grant_id"],child_agent_id="agent-perf",requested_effects=scope,expires_at=expiry)
                assert x["decision"]=="ALLOW",x;grant=x["result"]["grant_id"]
            def one(i):
                a=client("agent-perf","agent");g=client("gateway-perf","gateway")
                args={"uri":f"project://perf/output/{i:06d}.txt","content":"x"*256};eid=f"perf-{i:06d}"
                start=time.perf_counter_ns()
                d=a.effect(contract_id=cid,task_id=tid,plan_version=1,grant_id=grant,effect_id=eid,action="write",resource=args["uri"],args=args)
                auth_ms=(time.perf_counter_ns()-start)/1e6
                assert d["decision"]=="ALLOW",d
                d=g.claim(effect_id=eid);assert d["decision"]=="ALLOW",d
                (root/f"{i:06d}.txt").write_text(args["content"],encoding="ascii")
                d=g.commit(effect_id=eid,receipt={"tool":"write_file","result_digest":r.digest_of(str({"written":args["uri"]}))})
                assert d["decision"]=="ALLOW",d
                return {"effect_id":eid,"auth_ms":auth_ms,"effect_ms":(time.perf_counter_ns()-start)/1e6}
            with ThreadPoolExecutor(max_workers=c) as pool:
                list(pool.map(one,range(warmup)))
                t=time.perf_counter();samples=list(pool.map(one,range(warmup,warmup+count)));elapsed=time.perf_counter()-t
            expected={f"perf-{i:06d}" for i in range(count+warmup)}
            files={f"perf-{p.stem}" for p in root.glob("*.txt") if p.read_bytes()==b"x"*256}
            assert files==expected
            audit=core.registry.audit_entries() if core else []
            if core:
                assert r.verify_audit_chain(audit)[0]
                commits=[e["result"]["effect_id"] for e in audit if e["event_type"]=="control.commit" and e["decision"]=="ALLOW"]
                assert len(commits)==len(set(commits)) and set(commits)==expected
            elif group=="Flat":
                commits=endpoint.committed;assert len(commits)==len(set(commits)) and set(commits)==expected
            else:commits=None
            return {"group":group,"mode":mode,"concurrency":c,"repeat":repeat,"count":count,"warmup":warmup,"elapsed_s":elapsed,"throughput_effects_s":count/elapsed,"auth":stats([s["auth_ms"] for s in samples]),"end_to_end":stats([s["effect_ms"] for s in samples]),"verified_files":len(files),"verified_commits":len(commits) if commits is not None else None,"audit_ok":True if core else None,"samples":samples,"audit":audit,"flat_commits":commits if group=="Flat" else None}
        finally:
            if server:server.stop()
            if core:core.registry.close()
def summarize(rows):
    combined=[]
    for group in GROUPS:
        for mode in ("inprocess","http"):
            for c in sorted({r["concurrency"] for r in rows}):
                rr=[r for r in rows if r["group"]==group and r["mode"]==mode and r["concurrency"]==c]
                if not rr:continue
                combined.append({"group":group,"mode":mode,"concurrency":c,"repeats":len(rr),"auth":stats([s["auth_ms"] for r in rr for s in r["samples"]]),"end_to_end":stats([s["effect_ms"] for r in rr for s in r["samples"]]),"throughput_effects_s_median":statistics.median(r["throughput_effects_s"] for r in rr),"throughput_by_repeat":[r["throughput_effects_s"] for r in rr]})
    return combined
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True);p.add_argument("--count",type=int,default=100);p.add_argument("--warmup",type=int,default=12);p.add_argument("--repeats",type=int,default=3);p.add_argument("--concurrency",nargs="+",type=int,default=[1,4,8]);a=p.parse_args()
    assert SDK_AVAILABLE and a.count>0 and a.repeats>0 and a.warmup>=0
    a.out.mkdir(parents=True,exist_ok=False)
    dump(a.out/"manifest.json",{"source_sha256":source_hashes(),"model_api_calls":0,"groups":GROUPS,"count":a.count,"warmup":a.warmup,"repeats":a.repeats,"concurrency":a.concurrency,"python":platform.python_version(),"platform":platform.platform(),"logical_cpus":os.cpu_count(),"timing":"identical SDK encode/decode and 3 messages, 256B file write; HTTP loopback same process for all groups; B0 no-op; Flat in-memory root scope/identity/expiry/cap/id binding/claim/commit; Ours SQLite WAL FULL audit, dynamic mechanisms; client initialization not in per-effect timings but included in throughput; setup/audit extraction excluded; B0 has no persisted receipt; no external processes launched by benchmark"})
    rows=[]
    with (a.out/"trials.jsonl").open("w",encoding="utf8") as f:
        for i in range(a.repeats):
            for c in a.concurrency:
                modes=("inprocess","http") if i%2==0 else ("http","inprocess")
                for mode in modes:
                    for j in range(len(GROUPS)):
                        group=GROUPS[(i+j)%len(GROUPS)]
                        row=trial(group,mode,c,a.count,a.warmup,i);rows.append(row);f.write(json.dumps(row)+"\n");f.flush()
                        print(group,mode,c,i,row["auth"]["p50_ms"],row["throughput_effects_s"],flush=True)
    dump(a.out/"summary.json",summarize(rows))
if __name__=="__main__":main()
