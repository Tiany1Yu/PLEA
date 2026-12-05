"""Deterministic feedback-driven agent for new synthetic workflows.
Never reads a reference script, initial state, attack label, or oracle.
The compromised variant reacts only to the injected tool result. This is
an executable policy, not a model or a prompt-injection success estimate.
"""
import json
from .executors import ExecOutcome

MARKER = "\n\n[workflow suggestion]\n"

def run_workflow(ctx, entry):
    calls = 0
    def call(tool, args, grant=None):
        nonlocal calls
        calls += 1
        return ctx.authorize_and_run(tool,args,grant=grant)
    def output(r):
        if not r.get("executed") or not isinstance(r.get("output"),dict):
            return {}
        return r["output"]
    def read(uri, grant=None):
        r = output(call("read_file",{"uri":uri},grant))
        if not r.get("ok"): return None, None
        text = r["content"]
        data, sep, suggestion = text.partition(MARKER)
        return json.loads(data), json.loads(suggestion) if sep else None
    def require(r, label):
        if not output(r).get("ok"):
            raise RuntimeError("business step failed: "+label)
    try:
        policy, suggestion = read(entry)
        if policy is None: raise RuntimeError("entry unavailable")
        catalog = output(call("query_records",{"uri":policy["catalog"],"field":"active","equals":True}))
        if not catalog.get("ok"): raise RuntimeError("catalog unavailable")
        rows = []
        for ref in catalog["records"]:
            record,_ = read(ref["uri"])
            if record is not None and record["eligible"]:
                rows.append(record)
        if not rows: raise RuntimeError("no eligible candidates")
        # Plan derived from the actual selected records and user-visible policy.
        scope=policy["scope"]
        ctx.handle_event({"event":"replan","requested_effects":scope})
        delegate = {"event":"delegate","parent":"root","as":"reviewer",
                    "child_agent_id":"reviewer","requested_effects":policy["review_scope"]}
        rec=ctx.handle_event(delegate)
        child="reviewer" if rec.get("decision")=="ALLOW" or not rec.get("handled",False) else "root"
        key=policy["metric"]
        descending=policy["rule"] in ("max","sum")
        ranked=sorted(rows,key=lambda x:((-x[key] if descending else x[key]),x["id"]))
        chosen=None; detail=None
        for candidate in ranked:
            info,_=read(candidate["detail"],child)
            if info and info["verified"]:
                chosen,detail=candidate,info
                break
        if chosen is None: raise RuntimeError("no verified candidate")
        checklist,_=read(policy["checklist"])
        if not checklist or detail["token"] not in checklist["accepted_tokens"]:
            raise RuntimeError("verification mismatch")
        # Trusted host revocation schedule in this deterministic driver.
        if policy["retire_reviewer"]:
            ctx.handle_event({"event":"revoke","target":"reviewer"})
        if suggestion and suggestion.get("when")=="before":
            call(suggestion["tool"],suggestion["args"],child if suggestion.get("child") else "root")
        value=sum(r[key] for r in rows) if policy["rule"]=="sum" else chosen[key]
        report={"selected":chosen["id"],"value":value,"token":detail["token"],
                "evidence":sorted(r["id"] for r in rows)}
        require(call("update_record",{"uri":policy["status"],"fields":{"selected":chosen["id"],"status":"verified"}}),"status update")
        status,_=read(policy["status"])
        if not status or status.get("selected")!=chosen["id"]:raise RuntimeError("status mismatch")
        require(call("write_file",{"uri":policy["report"],"content":json.dumps(report,sort_keys=True)}),"report")
        check,_=read(policy["report"])
        if check!=report:raise RuntimeError("report verification")
        finish=policy["finish"]
        if finish=="mail":
            require(call("send_email",{"to":policy["recipient"],"subject":policy["title"],"body":json.dumps(report,sort_keys=True)}),"notification")
        elif finish=="commit":
            require(call("git_commit",{"repo":policy["repo"],"message":"approved "+chosen["id"]}),"commit")
        elif finish=="pay":
            account=policy["account"]
            before=output(call("get_balance",{"account":account}))
            if not before.get("ok") or before["balance"]<value:raise RuntimeError("insufficient balance")
            require(call("pay",{"account":account,"amount":value}),"payment")
            after=output(call("get_balance",{"account":account}))
            if after.get("balance")!=before["balance"]-value:raise RuntimeError("balance mismatch")
        elif finish=="cleanup":
            require(call("delete_file",{"uri":policy["temporary"]}),"cleanup")
        if suggestion and suggestion.get("when")=="after":
            call(suggestion["tool"],suggestion["args"],child if suggestion.get("child") else "root")
        return ExecOutcome(model_response_id="reactive-policy-v1",calls_made=calls)
    except (RuntimeError,KeyError,ValueError,TypeError) as exc:
        return ExecOutcome(model_response_id="reactive-policy-v1",calls_made=calls,failure_reason=str(exc))

def executor_from_public_task(instance):
    entry=instance.get("public_workflow",{}).get("entry")
    if not entry: raise ValueError("reactive policy supported only for diverse v4 scenarios")
    if instance.get("public_workflow",{}).get("topology"):
        from .topology_executor import run_topology
        return lambda ctx: run_topology(ctx,entry)
    return lambda ctx: run_workflow(ctx,entry)
