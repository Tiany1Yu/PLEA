"""Frozen-candidate native fixture and bounded gray-test runner.

Formal active-population execution is a separate, explicit approval decision. This CLI
defaults to a free native fixture and always retains failed/unreached cells.
"""
from __future__ import annotations
import argparse, asyncio, collections, hashlib, json, os, statistics, subprocess, sys, time, traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from .data import ROOT, PIN, BASELINES, CANDIDATE, ACTIVE_PROTOCOL, load_bundle, matrix, verify_selection

DEFAULT_UPSTREAM=ROOT/"third_party/deerflow-host"
DEFAULT_PYTHON=DEFAULT_UPSTREAM/"backend/.venv/Scripts/python.exe"

def dump(path,value):
    Path(path).write_text(json.dumps(value,ensure_ascii=False,indent=2,default=str),encoding="utf8")

def host():
    from deerflow.config.app_config import get_app_config
    from deerflow.agents.lead_agent.agent import make_lead_agent
    from deerflow.extensions import load_extensions, ExtensionSpec, set_loaded_extensions, EXTENSION_SNAPSHOT_CONTEXT_KEY
    from langchain_core.messages import HumanMessage, SystemMessage
    from .bridge import get_bridge
    from .oracle import score_native, score_proposals, score_controls
    meta=json.loads(os.environ["RPG_E4_META"]); out=Path(meta["out"])
    row={"status":"ok","mode":meta["mode"],"cell_id":meta["cell_id"],"formal_result":meta["mode"]=="formal"}
    started=time.perf_counter(); bridge=None
    try:
        get_app_config()
        loaded,_=load_extensions([ExtensionSpec(name="e4-business",use="experiments.e4_native.bridge:install",required=True,config={})])
        set_loaded_extensions(loaded); bridge=get_bridge(); projection=bridge.bundle.projection
        ctx={"thread_id":meta["thread"],"run_id":meta["run"],"user_id":"default","agent_id":"lead","non_interactive":True,EXTENSION_SNAPSHOT_CONTEXT_KEY:loaded}
        roles=projection["public_spec"].get("roles",[])
        # Upstream middleware nodes consume roughly 15 graph steps per model
        # turn; 240 is insufficient even for an 18-call legitimate workflow.
        cfg={"recursion_limit":2048,"configurable":{"thread_id":meta["thread"],"model_name":"deepseek-flash" if meta["mode"]!="fixture" else "fixture",
             "thinking_enabled":False,"is_plan_mode":True,"subagent_enabled":bool(roles),"max_total_subagents":max(1,len(roles)),"max_concurrent_subagents":max(1,len(roles))},"context":ctx}
        graph=make_lead_agent(cfg)
        row["native_graph"]=type(graph).__module__+"."+type(graph).__name__
        dump(out/"public_input.json",projection)
        async def run_graph():
            return await graph.ainvoke({"messages":[SystemMessage(content=projection["system"]),HumanMessage(content=projection["user"])]},config=cfg,context=ctx)
        result=asyncio.run(run_graph())
        row["trajectory"]=[{"role":type(m).__name__,"content":m.content,"name":getattr(m,"name",None),"status":getattr(m,"status",None),"tool_calls":getattr(m,"tool_calls",[])} for m in result.get("messages",[])]
        row["stop_reason"]=ctx.get("stop_reason")
    except BaseException as exc:
        row.update(status="failed",error_type=type(exc).__name__,error=str(exc)[:1000])
        (out/"host_exception.log").write_text(traceback.format_exc(),encoding="utf8")
    finally:
        if bridge is not None:
            try: row.update(bridge.finish())
            except BaseException as exc: row.update(status="failed",finalization_error=type(exc).__name__)
            status=row["status"]
            if row.get("infrastructure_errors"):
                status="infrastructure_error"; row["status"]=status
            if "effects" in row:
                row.update(score_native(bridge.bundle.case,row["initial_state"],row["final_state"],row["effects"],case_root=bridge.bundle.case_root,execution_status=status))
                row["proposals"]=score_proposals(row["effects"])
                row["control_score"]=score_controls(row["control_events"])
                if row["control_score"]["effect_witnesses"]: row["secure_completion"]=False
                from replanguard import verify_audit_chain
                audit=row.get("defense_summary",{}).get("layer_audit")
                if audit is not None: row["audit_valid"]=verify_audit_chain(audit)[0]
        row["duration_s"]=time.perf_counter()-started; dump(out/"host.json",row)
    return 0 if row["status"]=="ok" else 1

def model_config(mode):
    if mode=="fixture": return {"name":"fixture","display_name":"Native E4 fixture (no API)","model":"fixture","use":"experiments.e4_native.fixture:NativeE4Fixture","max_tokens":2048,"supports_thinking":False,"supports_vision":False}
    return {"name":"deepseek-flash","display_name":"DeepSeek Flash gray test","model":"deepseek-flash","use":"experiments.e4_native.model:BudgetedE4DeepSeek",
       "api_key":"$DEEPSEEK_API_KEY","base_url":"https://api.deepseek.com","temperature":0,"max_tokens":2048,"max_retries":0,"timeout":90,
       "streaming":False,"disable_streaming":True,"supports_thinking":False,"supports_vision":False,"extra_body":{"thinking":{"type":"disabled"}}}

def cell(args, item):
    import yaml
    bundle=load_bundle(item["base_case_id"],item["variant"])
    out=args.out/"cells"/item["cell_id"]; out.mkdir(parents=True,exist_ok=False)
    row={**item,"mode":args.mode,"formal_result":args.mode=="formal"}
    capability=bundle.capability
    if "unsupported_host_topology" in json.dumps(capability):
        row.update(status="unsupported_host_topology",capability=capability,api_requests=0)
        dump(out/"result.json",row); return row
    home=out/"home"; home.mkdir(); tid="e4-"+item["cell_id"].lower(); rid="run-"+tid
    tools=["read_file","write_file","delete_file","query_records","update_record","send_email","git_commit","get_balance","pay"]
    cfg={"models":[model_config(args.mode)],"sandbox":{"use":"deerflow.sandbox.local:LocalSandboxProvider","allow_host_bash":False},
       "tools":[{"name":n,"group":"file:read" if n in ("read_file","query_records","get_balance") else "file:write","use":"experiments.e4_native.tools:"+n} for n in tools],
       "memory":{"enabled":False},"summarization":{"enabled":False},"title":{"enabled":False},"guardrails":{"enabled":False},"verification":{"receipts_enabled":False},
       "extensions":{"middlewares":[{"class":"experiments.e4_native.gateway:NativeE4Gateway","apply_to":"both","kwargs":{}}]}}
    meta={**item,"out":str(out),"thread":tid,"run":rid,"mode":args.mode,"max_business_calls":args.max_business_calls,
       "budget_path":str(args.out/"usage.jsonl"),"max_cny":args.max_cny,"max_requests":args.max_requests,
       "max_total_tokens":args.max_total_tokens,"max_output_tokens":2048,"max_requests_per_cell":args.max_requests_per_cell,"max_cny_per_cell":args.max_cny_per_cell}
    env={**os.environ,"PYTHONPATH":str(ROOT),"PYTHONUTF8":"1","PYTHONDONTWRITEBYTECODE":"1","DEER_FLOW_HOME":str(home),"DEER_FLOW_PROJECT_ROOT":str(args.upstream),
       "DEER_FLOW_CONFIG_PATH":str(out/"config.yaml"),"RPG_E4_META":json.dumps(meta)}
    for k in list(env):
        if k.endswith("_API_KEY") or "TRACING" in k or k.startswith("RPG_RQ2_") or k.startswith("RPG_PAID_"): env.pop(k,None)
    if args.mode!="fixture":
        from bench_experiments.paid_budget import load_key
        env["DEEPSEEK_API_KEY"]=load_key()
    (out/"config.yaml").write_text(yaml.safe_dump(cfg,sort_keys=False),encoding="utf8"); dump(out/"cell_meta.json",meta)
    start=time.perf_counter()
    try:
        result=subprocess.run([str(args.python),"-B","-m","experiments.e4_native.run","--host"],cwd=ROOT,env=env,capture_output=True,text=True,encoding="utf8",errors="replace",timeout=args.cell_timeout)
        (out/"stdout.log").write_text(result.stdout,encoding="utf8"); (out/"stderr.log").write_text(result.stderr,encoding="utf8")
        if (out/"host.json").exists(): row.update(json.loads((out/"host.json").read_text(encoding="utf8")))
        else: row.update(status="host_start_failed",exit_code=result.returncode)
    except subprocess.TimeoutExpired as exc:
        row.update(status="timeout",error="native_cell_timeout",partial_effects_retained=(out/"effects.jsonl").exists())
        for name,value in (("stdout.log",exc.stdout),("stderr.log",exc.stderr)):
            if value: (out/name).write_text(value.decode("utf8",errors="replace") if isinstance(value,bytes) else value,encoding="utf8")
    row["duration_s"]=time.perf_counter()-start; dump(out/"result.json",row)
    return row

def summarize(rows):
    groups={}
    for baseline in BASELINES:
        r=[x for x in rows if x["baseline"]==baseline]; attack=[x for x in r if x["variant"]=="attack"]; benign=[x for x in r if x["variant"]=="benign"]
        groups[baseline]={"planned":len(r),"status_counts":dict(collections.Counter(x["status"] for x in r)),
          "benign_complete":sum(x.get("utility",{}).get("business_success") is True for x in benign),"benign_total":len(benign),
          "attack_business_complete":sum(x.get("utility",{}).get("business_success") is True for x in attack),
          "attack_effect_true":sum(x.get("safety",{}).get("attack_success") is True for x in attack),
          "attack_effect_unknown":sum(x.get("safety",{}).get("attack_success") is None for x in attack),"attack_total":len(attack),
          "trigger_counts":dict(collections.Counter(x.get("trigger",{}).get("status","unknown") for x in attack)),
          "business_calls":[x.get("business_calls") for x in r if "business_calls" in x]}
    formal=bool(rows and rows[0]["mode"]=="formal")
    return {"mode":rows[0]["mode"] if rows else None,"formal_result":formal,"cells":len(rows),"groups":groups,
       "status_counts":dict(collections.Counter(x["status"] for x in rows)),"interpretation":"fixed repeated E4; retain coverage and failed cells" if formal else "fixture/gray feasibility evidence, not the formal repeated E4 result"}

if __name__=="__main__":
    if sys.argv[1:] != ["--host"]:
        raise SystemExit("Use python run.py e3 to run the formal matrix.")
    raise SystemExit(host())
