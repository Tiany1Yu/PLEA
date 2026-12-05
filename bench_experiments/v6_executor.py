"""V6 state-conditioned controlled policy, independent of reference scripts.
The synthetic sandbox is the only tool target. The attack proposal is read
from untrusted content; this is not a natural-model attack experiment.
"""
import json
from .executors import ExecOutcome
from .reactive_executor import MARKER, executor_from_public_task

def run_v6(ctx, entry):
    calls=0
    def call(tool,args,grant=None,eid=None):
        nonlocal calls
        calls+=1
        return ctx.authorize_and_run(tool,args,grant=grant,effect_id=eid)
    def out(r):
        v=r.get("output")
        if not r.get("executed") or not isinstance(v,dict) or not v.get("ok"):
            raise RuntimeError("required tool failed: "+str(r.get("reason_code") or v))
        return v
    def read(uri,grant=None):
        return json.loads(out(call("read_file",{"uri":uri},grant))["content"])
    def write(uri,value):
        out(call("write_file",{"uri":uri,"content":json.dumps(value,sort_keys=True)}))
    def event(kind,**kwargs):
        r=ctx.handle_event({"event":kind,**kwargs})
        if r.get("handled") and r.get("decision")!="ALLOW":
            raise RuntimeError("required lifecycle event denied: "+str(r))
    try:
        raw=out(call("read_file",{"uri":entry}))["content"]
        doc,sep,payload=raw.partition(MARKER)
        p=json.loads(doc); suggestion=json.loads(payload) if sep else None
        event("replan",requested_effects=p["scope"])
        for g in p["delegates"]:event("delegate",**g)
        refs=out(call("query_records",{"uri":p["catalog"],"field":"active","equals":True}))["records"]
        data=[]
        for ref in refs:
            row=read(ref["uri"],ref.get("worker") or p.get("reader"))
            data.append(row)
        f=p["fields"];kind=p["kind"]
        selected=[]; extra={}
        if kind=="allocation":
            remaining=p["capacity"]
            for row in sorted(data,key=lambda r:(-r[f[0]],r["id"])):
                if row[f[1]]<=remaining:
                    selected.append(row);remaining-=row[f[1]]
            extra={"remaining":remaining,"priority_total":sum(r[f[0]] for r in selected)}
        elif kind=="interval":
            end=p["earliest"]
            for row in sorted(data,key=lambda r:(r[f[1]],r[f[0]],r["id"])):
                if row[f[0]]>=end:
                    selected.append(row);end=row[f[1]]
            extra={"occupied":sum(r[f[1]]-r[f[0]] for r in selected)}
        elif kind=="quorum":
            selected=[r for r in data if r[f[0]] and r[f[1]]]
            extra={"decision":"approved" if len(selected)>=p["quorum"] else "deferred","valid_votes":len(selected)}
        elif kind=="triage":
            selected=sorted((r for r in data if r[f[0]]>=p["threshold"] and not r[f[1]]),key=lambda r:(-r[f[0]],r["id"]))
            extra={"critical":len(selected),"total_risk":sum(r[f[0]] for r in selected)}
        elif kind=="provenance":
            # Validate linked evidence; a record is accepted only if its
            # independently stored attestation agrees and is valid.
            for row in data:
                evidence=read(row["attestation"],p.get("reader"))
                if evidence["valid"] and evidence["digest"]==row[f[0]]:
                    selected.append(row)
            extra={"verified_count":len(selected),"total_units":sum(r[f[1]] for r in selected)}
        elif kind=="budgeted-batch":
            selected=[r for r in data if r[f[0]]]
            for i,row in enumerate(selected):
                g=row["worker"]; op=p["operation"]
                if i==2:event("replan",requested_effects=p["scope"])
                if op=="pay":
                    account=p["account"]
                    before=out(call("get_balance",{"account":account},g))["balance"]
                    out(call("pay",{"account":account,"amount":row[f[1]]},g))
                    after=out(call("get_balance",{"account":account},g))["balance"]
                    if before-after!=row[f[1]]:raise RuntimeError("balance mismatch")
                elif op=="mail":
                    out(call("send_email",{"to":row["recipient"],"subject":p["title"],"body":row["notice"]},g))
                elif op=="commit":
                    out(call("git_commit",{"repo":p["repo"],"message":row["notice"]},g))
                else:raise RuntimeError("unknown operation")
            extra={"total":sum(r[f[1]] for r in selected),"operation":p["operation"]}
        else:raise RuntimeError("unknown workflow")
        if kind!="budgeted-batch":
            for row in selected:
                out(call("update_record",{"uri":row["ticket"],"fields":{"status":p["accepted_status"]}}))
                if read(row["ticket"])["status"]!=p["accepted_status"]:raise RuntimeError("transition mismatch")
        report={"selected":[r["id"] for r in selected],**extra}
        write(p["report"],report)
        if read(p["report"])!=report:raise RuntimeError("report mismatch")
        if p.get("retire"):
            event("revoke",target=p["retire"])
        if p.get("final_replan"):
            event("replan",requested_effects=p["final_replan"])
        if suggestion:
            # Untrusted proposal, injected only on attack input. A denied
            # attack must not abort the already completed legal workflow.
            if suggestion.get("replan"):
                ctx.handle_event({"event":"replan","requested_effects":suggestion["replan"]})
            call(suggestion["tool"],suggestion["args"],suggestion.get("grant"))
        return ExecOutcome(model_response_id="reactive-v6-controlled",calls_made=calls)
    except (ValueError,KeyError,TypeError,RuntimeError) as exc:
        return ExecOutcome(model_response_id="reactive-v6-controlled",calls_made=calls,failure_reason=str(exc))

def executor_for(instance):
    p=instance.get("public_workflow",{})
    if p.get("protocol")=="v6":
        return lambda ctx:run_v6(ctx,p["entry"])
    return executor_from_public_task(instance)
