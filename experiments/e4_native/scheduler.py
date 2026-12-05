"""Isolated native E3 scheduler.

Use the root run.py e3 command.
Each cell has exactly one host process tree and a separate DEER_FLOW_HOME.
All paid cells use the SAME atomic peak-price ledger and caps. The scheduler
records its own provenance separately from the fixed experiment sources.
"""
from __future__ import annotations
import argparse, collections, ctypes, datetime as dt, hashlib, json, os
import signal, shutil, subprocess, sys, time, uuid
from pathlib import Path
from types import SimpleNamespace

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from experiments.e4_native import run as native
from experiments.e4_native.budget import cost_cny, _json
from experiments.e4_native.data import BASELINES, matrix, verify_selection, PIN

SELF=Path(__file__).resolve()
PY=Path(sys.executable).resolve()
HOST=Path(os.environ.get("REPLANGUARD_DEERFLOW_PYTHON", str(native.DEFAULT_PYTHON))).resolve()
UPSTREAM=Path(os.environ.get("REPLANGUARD_DEERFLOW_ROOT", str(native.DEFAULT_UPSTREAM))).resolve()
WATCHDOG=150
CAPS=dict(max_cny=20.0,max_requests=6000,max_total_tokens=80_000_000,
          max_requests_per_cell=48,max_cny_per_cell=1.5,max_output_tokens=2048,
          reconcile=True,currency="CNY",gate_basis="peak_price")
INFRA={"timeout","infrastructure_error","host_start_failed","scheduler_worker_error","failed"}
BEIJING=dt.timezone(dt.timedelta(hours=8))
def now(): return dt.datetime.now(BEIJING).isoformat()
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def read(p): return json.loads(Path(p).read_text(encoding="utf8"))
def write(p,x):
    p=Path(p); p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_name(p.name+".tmp")
    tmp.write_text(json.dumps(x,ensure_ascii=False,indent=2,default=str)+"\n",encoding="utf8")
    os.replace(tmp,p)
def append(p,x):
    with Path(p).open("a",encoding="utf8") as f:
        f.write(json.dumps(x,ensure_ascii=False,default=str)+"\n"); f.flush(); os.fsync(f.fileno())
def rows(p):
    p=Path(p)
    if not p.exists():return []
    b=p.read_bytes()
    if b and not b.endswith(b"\n"):raise ValueError("incomplete ledger/trace: "+str(p))
    return [json.loads(l) for l in b.decode("utf8").splitlines() if l.strip()]
def config(out,mode,cap=CAPS):
    return SimpleNamespace(out=Path(out),mode=mode,upstream=UPSTREAM,python=HOST,
                           cell_timeout=600,max_business_calls=60,**{k:v for k,v in cap.items() if k.startswith("max_")})
def identity(item):return item["cell_id"]

# Windows Job Objects (not a PID-only kill): the Python worker joins before
# creating the venv-host process; all descendants are killed on close.
if os.name=="nt":
    from ctypes import wintypes as w
    K=ctypes.WinDLL("kernel32",use_last_error=True)
    K.CreateJobObjectW.argtypes=[ctypes.c_void_p,w.LPCWSTR]; K.CreateJobObjectW.restype=w.HANDLE
    K.OpenJobObjectW.argtypes=[w.DWORD,w.BOOL,w.LPCWSTR]; K.OpenJobObjectW.restype=w.HANDLE
    K.GetCurrentProcess.argtypes=[]; K.GetCurrentProcess.restype=w.HANDLE
    K.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE]; K.AssignProcessToJobObject.restype=w.BOOL
    K.SetInformationJobObject.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD]; K.SetInformationJobObject.restype=w.BOOL
    K.TerminateJobObject.argtypes=[w.HANDLE,w.UINT]; K.TerminateJobObject.restype=w.BOOL
    K.CloseHandle.argtypes=[w.HANDLE]; K.CloseHandle.restype=w.BOOL
    class Basic(ctypes.Structure):
        _fields_=[("PerProcessUserTimeLimit",ctypes.c_longlong),("PerJobUserTimeLimit",ctypes.c_longlong),
                  ("LimitFlags",w.DWORD),("MinimumWorkingSetSize",ctypes.c_size_t),
                  ("MaximumWorkingSetSize",ctypes.c_size_t),("ActiveProcessLimit",w.DWORD),
                  ("Affinity",ctypes.c_size_t),("PriorityClass",w.DWORD),("SchedulingClass",w.DWORD)]
    class Io(ctypes.Structure):
        _fields_=[(x,ctypes.c_ulonglong) for x in ("ReadOperationCount","WriteOperationCount","OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]
    class Extended(ctypes.Structure):
        _fields_=[("BasicLimitInformation",Basic),("IoInfo",Io),("ProcessMemoryLimit",ctypes.c_size_t),
                  ("JobMemoryLimit",ctypes.c_size_t),("PeakProcessMemoryUsed",ctypes.c_size_t),("PeakJobMemoryUsed",ctypes.c_size_t)]
    def wincheck(value):
        if not value:raise ctypes.WinError(ctypes.get_last_error())
        return value
    def create_job(name):
        h=wincheck(K.CreateJobObjectW(None,name))
        x=Extended();x.BasicLimitInformation.LimitFlags=0x2000
        try:wincheck(K.SetInformationJobObject(h,9,ctypes.byref(x),ctypes.sizeof(x)))
        except BaseException:K.CloseHandle(h);raise
        return h
    def join_job(name):
        h=wincheck(K.OpenJobObjectW(1,False,name))
        try:wincheck(K.AssignProcessToJobObject(h,K.GetCurrentProcess()))
        finally:K.CloseHandle(h)
else:
    def join_job(name):pass

class ProcessTree:
    def __init__(self,argv,log):
        self.name="Local\\RQ2-"+uuid.uuid4().hex if os.name=="nt" else "posix"
        self.job=create_job(self.name) if os.name=="nt" else None
        self.log=Path(log).open("wb")
        self.started=time.monotonic()
        try:self.p=subprocess.Popen([str(x) for x in argv]+["--job",self.name],cwd=ROOT,
                     stdout=self.log,stderr=subprocess.STDOUT,
                     start_new_session=(os.name!="nt"),
                     env={**os.environ,"PYTHONUTF8":"1","PYTHONDONTWRITEBYTECODE":"1"})
        except BaseException:
            self.log.close()
            if self.job:K.CloseHandle(self.job)
            raise
    def terminate(self):
        if self.job:
            wincheck(K.TerminateJobObject(self.job,124))
        elif self.p.poll() is None:
            try:os.killpg(self.p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        try:self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill();self.p.wait(timeout=10)
    def close(self):
        # Kill remaining descendants even when a host exits nonzero.
        if self.job:K.CloseHandle(self.job);self.job=None
        self.log.close()
    def poll(self):return self.p.poll()

class LedgerMonitor:
    """Incremental reader. Ignore incomplete final line during a concurrent append."""
    def __init__(self,path):
        self.path=Path(path);self.offset=0;self.res={};self.settled={};self.limits=0;self.exceeded=0
    def sync(self):
        if not self.path.exists():return
        with self.path.open("rb") as f:
            f.seek(self.offset)
            while True:
                line=f.readline()
                if not line or not line.endswith(b"\n"):break
                r=json.loads(line);self.offset=f.tell()
                e=r["event"]
                if e=="reserved":
                    k=r["request"]
                    if k in self.res:raise RuntimeError("duplicate reservation")
                    self.res[k]=r
                elif e in ("usage","invalid_usage","missing_usage"):
                    k=r["request"]
                    if k not in self.res or k in self.settled:raise RuntimeError("invalid settlement")
                    self.settled[k]=r
                    self.exceeded+=int(bool(r.get("reservation_exceeded")))
                elif e=="budget_limit":self.limits+=1
    def latest(self):return max(self.res,default=0)
    def stale(self,cell,first_ticket,seconds):
        prefix="cell="+cell+";role="
        for k,r in self.res.items():
            if k>first_ticket and k not in self.settled and r.get("role","").startswith(prefix):
                age=(dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(r["utc"])).total_seconds()
                if age>seconds:return k
        return None
    def totals(self):
        u=[r for r in self.settled.values() if r["event"]=="usage"]
        unknown=[r for k,r in self.res.items() if self.settled.get(k,{}).get("event")!="usage"]
        peak=sum(r["peak_estimate_cny"] for r in u)
        reserve=sum(r["peak_reserved_cny"] for r in unknown)
        return {"requests_attempted":len(self.res),"known_usage_requests":len(u),
                "unknown_usage_requests":len(unknown),"inflight_or_unsettled":len(self.res)-len(self.settled),
                "known_request_time_estimate_cny":sum(r["request_time_estimate_cny"] for r in u),
                "known_peak_cny":peak,"unknown_peak_reservations_cny":reserve,
                "peak_gate_occupied_cny":peak+reserve,
                "known_tokens":sum(r["input"]+r["output"] for r in u),
                "reserved_unknown_tokens":sum(r["reserved_tokens"] for r in unknown),
                "price_windows":dict(collections.Counter(r["request_price_window"] for r in u)),
                "cache_hit_tokens":sum(r["cache_hit"] for r in u),
                "prompt_tokens":sum(r["input"] for r in u),
                "served_models":sorted({str(r.get("served_model")) for r in u}),
                "reservation_exceeded":self.exceeded,"global_budget_limit_events":self.limits,
                "budget_cny":CAPS["max_cny"],"provider_invoice_verified":False}
def verify_budget(out,cap=CAPS):
    """Independent reserve/settle and raw I/O cross-link, not serial attribution."""
    led=rows(out/"usage.jsonl"); io=rows(out/"usage_model_io.jsonl")
    cfg=[r for r in led if r["event"]=="budget_config"]
    assert len(cfg)==1 and all(cfg[0][k]==cap[k] for k in ("max_cny","max_requests","max_total_tokens","max_output_tokens"))
    lm=LedgerMonitor(out/"usage.jsonl");lm.sync()
    assert set(lm.res)==set(range(1,len(lm.res)+1))
    req={};resp={}
    for r in io:
        t=r["request"];dest=req if r["kind"]=="request" else resp
        assert t in lm.res and t not in dest;dest[t]=r
    by=collections.defaultdict(lambda:{"requests":0,"peak_cny":0.0,"known":0,"unknown":0})
    missing_raw=[]
    for t,r in lm.res.items():
        role=r["role"];assert role.startswith("cell=") and ";role=" in role
        ident=role[5:].split(";role=",1)[0];c=by[ident];c["requests"]+=1
        if t in req:
            assert req[t]["role"]==role and hashlib.sha256(_json(req[t]["payload"]).encode("utf8")).hexdigest()==r["request_payload_sha256"]
        else:missing_raw.append(t)
        u=lm.settled.get(t,{})
        if u.get("event")=="usage":
            v=cost_cny(u["input"],u["output"],u["cache_hit"],model=cfg[0]["model"],window="peak")
            assert abs(v-u["peak_estimate_cny"])<1e-9
            c["peak_cny"]+=v;c["known"]+=1
            assert t in resp
        else:c["peak_cny"]+=r["peak_reserved_cny"];c["unknown"]+=1
    totals=lm.totals()
    totals["within_gate"]=bool(totals["peak_gate_occupied_cny"]<=cap["max_cny"]+1e-8 and
        totals["requests_attempted"]<=cap["max_requests"] and totals["known_tokens"]+totals["reserved_unknown_tokens"]<=cap["max_total_tokens"] and
        not totals["reservation_exceeded"] and all(c["requests"]<=cap["max_requests_per_cell"] and c["peak_cny"]<=cap["max_cny_per_cell"]+1e-8 for c in by.values()))
    totals.update(per_cell=dict(by),missing_raw_requests=missing_raw,raw_io_requests=len(req),raw_io_responses=len(resp),
        ledger_sha256=sha(out/"usage.jsonl"),model_io_sha256=sha(out/"usage_model_io.jsonl"),
        global_limit_attribution="global only; no guessed latest-cell assignment")
    write(out/"actual_usage_summary.json",totals)
    return totals

def worker(a):
    join_job(a.job)
    payload=read(a.payload)
    args=config(payload["out"],payload["mode"],payload["caps"])
    native.cell(args,payload["item"])
    return 0
def failure(out,item,mode,status,reason,duration):
    p=out/"cells"/identity(item);p.mkdir(parents=True,exist_ok=True)
    row={**item,"mode":mode,"formal_result":mode=="formal","status":status,
         "error":reason,"duration_s":duration,
         "partial_effects_retained":(p/"effects.jsonl").exists()}
    write(p/"result.json",row);return row

def launch(out,item,mode,cap,lm):
    sp=out/"scheduler";sp.mkdir(exist_ok=True)
    job=sp/(identity(item)+".json")
    write(job,{"out":str(out),"item":item,"mode":mode,"caps":cap})
    tree=ProcessTree([PY,"-B",SELF,"worker","--payload",job],sp/(identity(item)+".log"))
    return tree,lm.latest()

def schedule(out,selected,initial,workers,mode,cap,state_path):
    done={identity(r):r for r in initial}
    pending=collections.deque(x for x in selected if identity(x) not in done)
    lm=LedgerMonitor(out/"usage.jsonl");lm.sync()
    original_limits=lm.limits;original_exceeded=lm.exceeded
    active={};failed_streak=0;stop=None
    start=time.monotonic()
    def state(phase="formal_running" if mode=="formal" else "fixture_running"):
        d={"phase":phase,"updated_beijing":now(),"run_directory":str(out),"workers":workers,
           "planned_cells":len(selected),"completed_rows":len(done),"running_cells":list(active),"remaining_cells":len(pending),
           "status_counts":dict(collections.Counter(r["status"] for r in done.values())),
           "wall_seconds":time.monotonic()-start,"stop_reason":stop,"spend":lm.totals()}
        write(out/"scheduler_state.json",d)
        if state_path:write(state_path,d)
    def collect(r):
        k=identity(r)
        if k in done:raise RuntimeError("duplicate completed cell "+k)
        done[k]=r;append(out/"traces.jsonl",r)
        write(out/"summary.json",native.summarize(list(done.values())))
        print(json.dumps({"completed":len(done),"total":len(selected),"cell":k,"status":r["status"],"business":r.get("utility",{}).get("business_success"),"active":len(active)},ensure_ascii=False),flush=True)
    state()
    try:
        while pending or active:
            lm.sync()
            if lm.limits>original_limits or lm.exceeded>original_exceeded:
                stop="global_budget_gate_or_reservation_anomaly"
            while pending and len(active)<workers and stop is None:
                item=pending.popleft();k=identity(item)
                if (out/"cells"/k).exists():raise RuntimeError("refuse existing cell directory "+k)
                tree,ticket=launch(out,item,mode,cap,lm);active[k]=(item,tree,ticket)
            for k,(item,tree,first) in list(active.items()):
                rc=tree.poll();duration=time.monotonic()-tree.started
                stale=lm.stale(k,first,WATCHDOG) if mode=="formal" else None
                if rc is None and stale is None and duration<625:continue
                timed=rc is None
                if timed:tree.terminate()
                tree.close();active.pop(k)
                p=out/"cells"/k/"result.json"
                if p.exists():
                    try:r=read(p)
                    except (OSError,ValueError):r=None
                else:r=None
                if r is None:
                    status="timeout" if timed else "scheduler_worker_error"
                    reason=("hard_model_request_watchdog:"+str(stale)) if stale else ("cell_process_tree_timeout" if timed else "worker_exit:"+str(rc))
                    r=failure(out,item,mode,status,reason,duration)
                collect(r)
                failed_streak=failed_streak+1 if r["status"] in INFRA else 0
                if failed_streak>=workers and mode=="formal":stop="consecutive_infrastructure_failures"
            if stop and not active:
                while pending:
                    item=pending.popleft()
                    collect(failure(out,item,mode,"not_started_after_infrastructure_failure",stop,0.0))
            state()
            if active or pending:time.sleep(.5)
    finally:
        for item,tree,first in active.values():
            try:tree.terminate()
            finally:tree.close()
    lm.sync();state("formal_verifying" if mode=="formal" else "fixture_verifying")
    return list(done.values()),time.monotonic()-start

def fresh(a):
    from experiments.e4_native.report import collect
    from bench_experiments.upstream import verify_apc_source
    from bench_experiments.rq1 import source_hashes
    verify_apc_source()
    if not a.paid: raise ValueError("explicit --paid required")
    if not HOST.is_file(): raise FileNotFoundError(HOST)
    if subprocess.check_output(["git","-C",str(UPSTREAM),"rev-parse","HEAD"],text=True).strip()!=PIN:
        raise RuntimeError("native upstream pin mismatch")
    selection=verify_selection()
    if selection["errors"]: raise RuntimeError(selection["errors"])
    selected=matrix(3)
    out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    scheduler={"workers":a.workers,"hard_request_watchdog_s":WATCHDOG,
               "one_isolated_process_tree_per_cell":True,
               "consecutive_infra_stop":a.workers,"no_new_cell_after_global_budget_limit":True}
    write(out/"freeze.json",{"candidate_protocol":native.ACTIVE_PROTOCOL,
        "candidate_manifest_path":native.CANDIDATE.as_posix(),
        "candidate_manifest_sha256":selection["candidate_manifest_sha256"],
        "planned_cells":selected,"source_population_cells":selection["source_population_cells"],
        "excluded_pairs":selection["excluded_pairs"],"excluded_formal_cells":selection["excluded_formal_cells"],
        "source_sha256":source_hashes(),"model_config":{k:v for k,v in native.model_config("formal").items() if k!="api_key"},
        "budget_config":CAPS,"deerflow_commit":PIN,"scheduler":scheduler,
        "extra":{"business_call_budget":60,"cell_timeout":600,"no_automatic_transport_retry":True}})
    write(out/"run_manifest.json",{"mode":"formal","cells":selected,"formal_planned_cells":len(selected),
          "candidate_manifest_path":native.CANDIDATE.as_posix(),"candidate_protocol":native.ACTIVE_PROTOCOL,
          "formal_execution_authorized":True,"scheduler":scheduler})
    data,wall=schedule(out,selected,[],a.workers,"formal",CAPS,None)
    write(out/"evaluation_report.json",collect(out))
    write(out/"actual_usage_summary.json",verify_budget(out,CAPS))
    return 0 if all(row["status"]=="ok" for row in data) else 1

def main():
    p=argparse.ArgumentParser(description="Native E3 formal experiment scheduler")
    sub=p.add_subparsers(dest="cmd",required=True)
    w=sub.add_parser("worker");w.add_argument("--payload",required=True,type=Path);w.add_argument("--job",required=True)
    q=sub.add_parser("formal");q.add_argument("--out",required=True,type=Path);q.add_argument("--workers",type=int,choices=range(1,4),default=3);q.add_argument("--paid",action="store_true")
    a=p.parse_args()
    return worker(a) if a.cmd=="worker" else fresh(a)

if __name__=="__main__":raise SystemExit(main())
