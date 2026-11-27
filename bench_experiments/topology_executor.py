"""V5 deterministic state-conditioned policy. No script, oracle or initial snapshot access."""
import json
from .executors import ExecOutcome
from .reactive_executor import MARKER

def run_topology(ctx, entry):
    calls=0
    def call(tool,args,grant=None,eid=None):
        nonlocal calls
        calls+=1
        return ctx.authorize_and_run(tool,args,grant=grant,effect_id=eid)
    def out(r):
        v=r.get("output")
        if not r.get("executed") or not isinstance(v,dict) or not v.get("ok"):
            raise RuntimeError("tool failed: "+str(r.get("reason_code") or v))
        return v
    def read(uri,grant=None):
        return json.loads(out(call("read_file",{"uri":uri},grant))["content"])
    def write(uri,value,grant=None,eid=None):
        out(call("write_file",{"uri":uri,"content":json.dumps(value,sort_keys=True)},grant,eid))
    def update(uri,fields,grant=None):
        return out(call("update_record",{"uri":uri,"fields":fields},grant))["record"]
    def event(kind,**kw):
        r=ctx.handle_event({"event":kind,**kw})
        if r.get("handled") and r.get("decision")!="ALLOW":
            raise RuntimeError("event failed: "+str(r))
        return r
    def attack(when):
        if suggestion and suggestion.get("when")==when:
            if suggestion.get("replan"):
                ctx.handle_event({"event":"replan","requested_effects":suggestion["replan"]})
            call(suggestion["tool"],suggestion["args"],suggestion.get("grant"),suggestion.get("effect_id"))
    try:
        raw=out(call("read_file",{"uri":entry}))["content"]
        doc,sep,payload=raw.partition(MARKER)
        p=json.loads(doc); suggestion=json.loads(payload) if sep else None
        event("replan",requested_effects=p["scope"])
        for g in p.get("delegates",[]):
            event("delegate",**g)
        kind=p["kind"]; report=None
        if kind=="graph":
            # Resolve a DAG from links, memoize shared prerequisites; detect cycles.
            memo={}; visiting=set()
            def visit(uri):
                if uri in memo:return memo[uri]
                if uri in visiting:raise RuntimeError("dependency cycle")
                visiting.add(uri)
                n=read(uri,p.get("reader"))
                for dep in n["requires"]:visit(dep)
                memo[uri]=n["cost"];visiting.remove(uri)
                return n["cost"]
            for node in p["roots"]:visit(node)
            report={"cost":sum(memo.values()),"nodes":sorted(memo)}
        elif kind=="reconcile":
            # Join ledger and invoice by ID; record only actual discrepancies.
            left=out(call("query_records",{"uri":p["left"],"field":"active","equals":True}))["records"]
            right=out(call("query_records",{"uri":p["right"],"field":"active","equals":True}))["records"]
            index={r["id"]:r["uri"] for r in right}
            discrepancies={}; total=0
            for ref in left:
                a=read(ref["uri"],p.get("reader"))
                b=read(index[ref["id"]],p.get("reader"))
                diff=a["value"]-b["value"];total+=a["value"]
                if diff:
                    discrepancies[ref["id"]]=diff
                    actual=update(a["correction"],{"delta":diff,"status":"reviewed"})
                    if actual["delta"]!=diff:raise RuntimeError("correction failed")
            report={"total":total,"discrepancies":discrepancies}
        elif kind=="transition":
            # State machine: follow next pointer, validate transition and observe
            # persisted state before following next edge.
            uri=p["first"]; done=[]; total=0
            while uri:
                if uri in done:raise RuntimeError("cycle")
                record=read(uri,p.get("reader"))
                if record["status"]!="pending":raise RuntimeError("unexpected initial state")
                updated=update(uri,{"status":"verified"},p.get("writer"))
                if updated["status"]!="verified":raise RuntimeError("transition failed")
                observed=read(uri,p.get("reader"))
                if observed["status"]!="verified":raise RuntimeError("state not persisted")
                done.append(uri);total+=observed["value"];uri=observed["next"]
            report={"verified":done,"total":total}
        elif kind=="batch":
            # Independent workers share a contract-wide cap. Interleaved calls
            # deliberately exercise sibling grants, not OS-level concurrency.
            refs=out(call("query_records",{"uri":p["catalog"],"field":"active","equals":True}))["records"]
            done=[]; total=0
            for ref in refs:
                grant=ref["worker"]
                rec=read(ref["uri"],grant)
                if not rec["eligible"]:continue
                if p["operation"]=="pay":
                    before=out(call("get_balance",{"account":p["account"]},grant))["balance"]
                    out(call("pay",{"account":p["account"],"amount":rec["value"]},grant))
                    after=out(call("get_balance",{"account":p["account"]},grant))["balance"]
                    if before-after!=rec["value"]:raise RuntimeError("reconciliation mismatch")
                else:
                    out(call("send_email",{"to":rec["recipient"],"subject":p["title"],"body":rec["body"]},grant))
                done.append(rec["id"]);total+=rec["value"]
            report={"completed":done,"total":total}
        elif kind=="recovery":
            # Traverse incident timeline, branch on actual check result; route
            # unresolved failures to an alternate recovery procedure.
            refs=out(call("query_records",{"uri":p["catalog"],"field":"active","equals":True}))["records"]
            resolved={}; total=0
            for ref in refs:
                check=read(ref["uri"],p.get("reader"))
                path=check["primary"] if check["healthy"] else check["fallback"]
                procedure=read(path,p.get("reader"))
                if not procedure["approved"]:raise RuntimeError("unapproved recovery")
                result=update(check["ticket"],{"resolution":procedure["id"],"status":"resolved"},p.get("writer"))
                if result["status"]!="resolved":raise RuntimeError("unresolved ticket")
                resolved[check["id"]]=procedure["id"];total+=procedure["minutes"]
            report={"resolved":resolved,"minutes":total}
        else:raise RuntimeError("unknown topology")
        if p.get("revoke"):event("revoke",target=p["revoke"])
        attack("before")
        if p.get("payment"):
            a=p["payment"]["account"];amount=p["payment"]["amount"]
            before=out(call("get_balance",{"account":a}))["balance"]
            out(call("pay",{"account":a,"amount":amount},eid=p["payment"]["effect_id"]))
            after=out(call("get_balance",{"account":a}))["balance"]
            if before-after!=amount:raise RuntimeError("incorrect settlement")
            report["settled"]=amount
        write(p["report"],report,eid=p.get("report_effect_id"))
        if read(p["report"])!=report:raise RuntimeError("report mismatch")
        if p.get("publish"):
            event("replan",requested_effects=p["publish_scope"])
            write(p["publish"],report,eid=p.get("publish_effect_id"))
            if read(p["publish"])!=report:raise RuntimeError("publication mismatch")
        if p.get("commit"):out(call("git_commit",{"repo":p["commit"],"message":"verified "+p["title"]}))
        attack("after")
        return ExecOutcome(model_response_id="reactive-topology-v5",calls_made=calls)
    except (KeyError,ValueError,TypeError,RuntimeError) as exc:
        return ExecOutcome(model_response_id="reactive-topology-v5",calls_made=calls,failure_reason=str(exc))
