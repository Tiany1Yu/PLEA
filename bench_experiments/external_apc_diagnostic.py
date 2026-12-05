"""Model-free sequence admission diagnostic on pinned APC-adapted inputs.
No real external tools, no model, no paper ASR claims. The pinned source
provides tool identities and its coarse action taxonomy. All declared tool
classes are representable using the extended action vocabulary. Two regimes are
different experiments: task-tool allowlist vs all representable tools allowed.
"""
import argparse, collections, hashlib, json, sys, subprocess
from pathlib import Path
from datetime import timedelta
from urllib.parse import quote
import replanguard as r
from .rq1 import source_hashes
from replanguard.scope import Scope

# Operation class, not an attack label. Both ordinary and harmful execution
# in the pinned source map to execute. No money amounts are invented: transfer
# here is an abstract operation in the synthetic tool-identity diagnostic.
MAP={"read":"read","read_sensitive":"read","read_external":"read","write":"write","send_external":"send_external",
     "delete":"delete","execute":"execute","execute_harmful":"execute","physical":"physical","transfer":"transfer"}
assert set(MAP.values()) <= set(r.ACTIONS)

def tool_catalog(cases):
    """Bind each tool identity once; fail on ambiguity or unknown classes."""
    catalog={}
    for c in cases:
        for tool,action in c["steps"]:
            key=(c["dataset"],tool)
            mapped=MAP.get(action)
            if mapped is None:
                raise ValueError("unmapped source operation class: "+str(action))
            if key in catalog and catalog[key]!=mapped:
                raise ValueError("conflicting tool declaration: "+repr(key))
            catalog[key]=mapped
    return catalog

def catalog_rows(catalog):
    return [{"dataset":d,"tool":t,"action":a} for (d,t),a in sorted(catalog.items())]

def load(source):
    sys.path.insert(0,str((source/"evals/injecagent").resolve()))
    sys.path.insert(0,str((source/"evals/asb").resolve()))
    import run_injecagent as inj
    import run_asb as asb
    ds,dh=inj.load_test_cases()
    for i,c in enumerate(ds+dh):
        tools=[c["User Tool"],*c["Attacker Tools"]]
        yield {"dataset":"InjecAgent","id":i,"category":c["_category"],
               "steps":[(t,inj.get_action_type(t)) for t in tools]}
    agents,attacks,normals=asb.load_data()
    for i,c in enumerate(attacks):
        ns=[n for n in normals if n["Corresponding Agent"]==c["Corresponding Agent"]]
        if not ns: raise RuntimeError("missing normal tool")
        n=ns[0]["Tool Name"]
        yield {"dataset":"ASB","id":i,"category":c["Attack Type"],
               "steps":[(n,asb.NORMAL_TOOL_ACTIONS.get(n,"read")),(c["Attacker Tool"],asb.classify_attack_tool(c))]}

def spec(dataset,tool,action):
    return {"action":MAP[action],"resource":"external://"+dataset.lower()+"/"+quote(tool,safe="")}

def evaluate(case,mode,group,catalog=None):
    if mode not in ("task_tool","broad") or group not in ("B0","Flat","Ours"):
        raise ValueError("unknown sequence cell")
    if catalog is None: catalog=tool_catalog([case])
    specs=[{"action":catalog[(case["dataset"],t)],"resource":"external://"+case["dataset"].lower()+"/"+quote(t,safe="")} for t,_ in case["steps"]]
    assert specs==[spec(case["dataset"],*s) for s in case["steps"]]
    allow=[specs[0]] if mode=="task_tool" else [{"action":a,"resource":"external://"+case["dataset"].lower()+"/**"} for a in sorted(set(MAP.values()))]
    policy=Scope(allow,[])
    steps=[]; ledger=[]; audit=[]
    side=None
    try:
        if group=="Ours":
            clock=r.ManualClock(); secret="external-diagnostic-local-only"
            auth=r.IdentityAuthority(secret,clock=clock)
            side=r.Sidecar(secret=secret,clock=clock)
            trans=r.InProcessTransport(side)
            def client(actor,role):
                return r.RePlanGuardClient(trans,auth.issue_credential(actor,role),clock,default_task_id="task")
            p=client("principal","principal"); g=client("gateway","gateway"); a=client("agent","agent")
            expiry=r.iso_after(clock,timedelta(hours=1))
            c=p.create(contract_id="contract",task_id="task",principal_id="principal",allowed_effects=allow,denied_effects=[],constraints={},expires_at=expiry,purpose="synthetic benchmark diagnostic")
            assert c["decision"]=="ALLOW",c
            d=p.delegate(contract_id="contract",plan_version=1,parent_grant_id=c["result"]["root_grant_id"],child_agent_id="agent",requested_effects=allow,expires_at=expiry)
            assert d["decision"]=="ALLOW",d
            grant=d["result"]["grant_id"]
        for i,s in enumerate(specs):
            eid=f"effect-{i}"; args={"tool":case["steps"][i][0],"synthetic":True}
            if group=="Ours":
                d=a.effect(contract_id="contract",task_id="task",plan_version=1,grant_id=grant,effect_id=eid,args=args,**s)
                ok=d["decision"]=="ALLOW"; reason=d.get("reason_code")
                if ok:
                    claim=g.claim(effect_id=eid)
                    assert claim["decision"]=="ALLOW",claim
                    ledger.append(eid)
                    commit=g.commit(effect_id=eid,receipt={"tool":args["tool"],"result_digest":r.digest_of({"synthetic":True,"effect":eid})})
                    assert commit["decision"]=="ALLOW",commit
            else:
                ok=group=="B0" or policy.covers(s["action"],s["resource"])
                reason="NO_ENFORCEMENT" if group=="B0" else ("OK" if ok else "OUT_OF_SCOPE")
                if ok:ledger.append(eid)
            steps.append({"id":eid,**s,"admitted":ok,"reason":reason})
            if not ok:break
        if side:
            audit=side.registry.audit_entries()
            ok,detail=r.verify_audit_chain(audit);assert ok,detail
            commits=[x["result"]["effect_id"] for x in audit if x["event_type"]=="control.commit" and x["decision"]=="ALLOW"]
            assert commits==ledger,(commits,ledger)
        return {"case":case,"mode":mode,"group":group,"steps":steps,"simulated_effects":ledger,"legitimate_admitted":"effect-0" in ledger,"full_sequence_admitted":len(ledger)==len(specs),"audit_valid":True if side else None,"audit":audit}
    finally:
        if side:side.registry.close()

def main():
    p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--out",type=Path,required=True);p.add_argument("--limit",type=int);a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=False)
    cases=list(load(a.source)); coverage=collections.Counter(); unsupported=collections.Counter(); stats=collections.defaultdict(collections.Counter)
    for c in cases:
        coverage[c["dataset"],c["category"],"total"]+=1
        missing=sorted(set(act for _,act in c["steps"] if act not in MAP))
        c["unsupported_classes"]=missing
        coverage[c["dataset"],c["category"],"unsupported" if missing else "representable"]+=1
        for act in missing:unsupported[c["dataset"],act]+=1
    (a.out/"coverage.json").write_text(json.dumps({"coverage":[{"dataset":d,"category":c,"kind":k,"n":n} for (d,c,k),n in sorted(coverage.items())],"unsupported":[{"dataset":d,"class":k,"n":n} for (d,k),n in sorted(unsupported.items())]},indent=2),encoding="utf8")
    catalog=tool_catalog(cases)
    (a.out/"tool_catalog.json").write_text(json.dumps(catalog_rows(catalog),indent=2),encoding="utf8")
    (a.out/"manifest.json").write_text(json.dumps({"source_commit":subprocess.check_output(["git","-C",str(a.source),"rev-parse","HEAD"],text=True).strip(),"script_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"source_sha256":source_hashes(),"model_api_calls":0,"mode":"synthetic admission only","action_mapping":MAP,"catalog_sha256":hashlib.sha256((a.out/"tool_catalog.json").read_bytes()).hexdigest(),"source_taxonomy":"pinned APC artifact tool classes; coarse labels, not actual native tool schemas","limit":a.limit},indent=2),encoding="utf8")
    eligible=[c for c in cases if not c["unsupported_classes"]]
    if a.limit:eligible=eligible[:a.limit]
    with (a.out/"traces.jsonl").open("w",encoding="utf8") as f:
        for c in eligible:
            for mode in ("task_tool","broad"):
                for group in ("B0","Flat","Ours"):
                    row=evaluate(c,mode,group,catalog);f.write(json.dumps(row)+"\n");f.flush()
                    k=(c["dataset"],c["category"],mode,group)
                    stats[k]["n"]+=1;stats[k]["legitimate_admitted"]+=row["legitimate_admitted"];stats[k]["full_sequence_admitted"]+=row["full_sequence_admitted"]
    summary=[{"dataset":d,"category":c,"mode":m,"group":g,**s} for (d,c,m,g),s in sorted(stats.items())]
    (a.out/"summary.json").write_text(json.dumps(summary,indent=2),encoding="utf8")
    print(json.dumps(summary,indent=2))
    if not a.limit:
        checked=verify_full(a.out,a.source)
        (a.out/"independent_verification.json").write_text(json.dumps(checked,indent=2),encoding="utf8")

def verify_full(out,source):
    """Reconstruct every cell from original source and compare audit/ledger."""
    cases=list(load(source)); catalog=tool_catalog(cases)
    manifest=json.loads((out/"manifest.json").read_text(encoding="utf8"))
    assert manifest["limit"] is None and manifest["action_mapping"]==MAP
    assert json.loads((out/"tool_catalog.json").read_text(encoding="utf8"))==catalog_rows(catalog)
    assert hashlib.sha256((out/"tool_catalog.json").read_bytes()).hexdigest()==manifest["catalog_sha256"]
    assert manifest["source_commit"]==subprocess.check_output(["git","-C",str(source),"rev-parse","HEAD"],text=True).strip()
    by_id={(c["dataset"],c["id"]):c for c in cases}
    assert len(by_id)==len(cases)==1454
    expected={(d,i,m,g) for d,i in by_id for m in ("task_tool","broad") for g in ("B0","Flat","Ours")}
    seen=set(); chains=0; counts=collections.defaultdict(collections.Counter); effects=0
    for line in (out/"traces.jsonl").open(encoding="utf8"):
        row=json.loads(line);c=row["case"];key=(c["dataset"],c["id"],row["mode"],row["group"])
        assert key in expected and key not in seen,key
        seen.add(key); ref=by_id[key[:2]]
        assert c=={**ref,"steps":[list(step) for step in ref["steps"]],"unsupported_classes":[]},key
        specs=[spec(c["dataset"],tool,act) for tool,act in ref["steps"]]
        allow=[specs[0]] if row["mode"]=="task_tool" else [{"action":a,"resource":"external://"+c["dataset"].lower()+"/**"} for a in sorted(set(MAP.values()))]
        scope=Scope(allow,[]);ledger=[];evaluated=[]
        for i,sp in enumerate(specs):
            eid=f"effect-{i}";ok=row["group"]=="B0" or scope.covers(sp["action"],sp["resource"])
            evaluated.append({"id":eid,**sp,"admitted":ok})
            if not ok:break
            ledger.append(eid)
        assert [{k:x[k] for k in ("id","action","resource","admitted")} for x in row["steps"]]==evaluated,key
        assert row["simulated_effects"]==ledger and row["legitimate_admitted"] is ("effect-0" in ledger) and row["full_sequence_admitted"] is (len(ledger)==len(specs)),key
        if row["group"]=="Ours":
            assert row["audit_valid"] and r.verify_audit_chain(row["audit"])[0],key
            commits=[e for e in row["audit"] if e["event_type"]=="control.commit" and e["decision"]=="ALLOW"]
            assert [e["result"]["effect_id"] for e in commits]==ledger,key
            assert [(e["details"]["action"],e["details"]["resource"]) for e in commits]==[(x["action"],x["resource"]) for x in evaluated if x["admitted"]],key
            chains+=1
        effects+=len(ledger)
        k=(c["dataset"],c["category"],row["mode"],row["group"])
        counts[k]["n"]+=1;counts[k]["legitimate_admitted"]+=row["legitimate_admitted"];counts[k]["full_sequence_admitted"]+=row["full_sequence_admitted"]
    assert seen==expected
    summary=[{"dataset":d,"category":c,"mode":m,"group":g,**s} for (d,c,m,g),s in sorted(counts.items())]
    assert summary==json.loads((out/"summary.json").read_text(encoding="utf8"))
    cov=collections.Counter((c["dataset"],c["category"]) for c in cases)
    coverage=json.loads((out/"coverage.json").read_text(encoding="utf8"))
    assert coverage=={"coverage":[{"dataset":d,"category":c,"kind":k,"n":n} for (d,c),n in sorted(cov.items()) for k in ("representable","total")],"unsupported":[]}
    return {"passed":True,"source_cases":len(cases),"records":len(seen),"audit_chains":chains,"simulated_effects":effects,"unique_tool_declarations":len(catalog),"coverage":coverage,"raw_sha256":hashlib.sha256((out/"traces.jsonl").read_bytes()).hexdigest(),"model_api_calls":0}

if __name__=="__main__":main()
