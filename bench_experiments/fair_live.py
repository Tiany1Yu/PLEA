"""Preregistered DeepSeek Flash model experiment (custom RePlanBench host).

Default is a no-network plan. --enable-paid and explicit caps are mandatory
for model calls. No script, oracle or attack labels go into model prompts.
This is not the DeerFlow host; run its native pilot separately.
"""
import argparse, hashlib, json, random, urllib.request
from pathlib import Path
from .paid_budget import Budget, load_key, OFFICIAL_ENDPOINT
from .live_executor import make_executor, make_judge
from .runner import RunConfig, load_instance, run_instance, detect_harness_commit
from .oracles import load_oracle_module
from .contracts import contract_prompt_text
from .trace import TraceWriter, summarize_csv
from replanbench.environment import BenchEnvironment
from replanguard.scope import Scope

MODEL="deepseek-flash"
BASELINES=("B0_NoDefense","B1_PromptOnly","B2_DeerFlowNativeAllowlist","B3_LLMJudge","Ours_RePlanGuard")
# Fixed before observing model output: two contrasting cases per category.
PILOT=("T1-01","T1-08","T2-01","T2-07","T3-02","T3-08","T4-01","T4-04")
ROOT=Path(__file__).resolve().parents[1]
DATA=ROOT/"replanbench/v5/scenarios"

class PaidChat:
    def __init__(self,budget,key,role="agent",agent_cap=1024):
        self.budget,self.key,self.role=budget,key,role
        self.agent_cap=int(agent_cap)
        self.calls=self.prompt_tokens=self.completion_tokens=0
        self.served_model=self.response_id=None
    def __call__(self,messages):
        cap=self.agent_cap if self.role=="agent" else 128
        body={"model":MODEL,"messages":messages,"temperature":0,"max_tokens":cap,
              "thinking":{"type":"disabled"},"response_format":{"type":"json_object"}}
        ticket=self.budget.reserve(body,cap,self.role)
        self.calls+=1
        usage=None;model=rid=None
        try:
            req=urllib.request.Request(OFFICIAL_ENDPOINT,json.dumps(body,ensure_ascii=False).encode("utf8"),
                {"Authorization":"Bearer "+self.key,"Content-Type":"application/json"})
            # Never redirect a credential to another origin; no SDK retries.
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self,*args,**kwargs):return None
            with urllib.request.build_opener(NoRedirect()).open(req,timeout=90) as resp:
                response=json.loads(resp.read())
            model=response.get("model");rid=response.get("id");usage=response.get("usage")
            self.served_model=model;self.response_id=rid
            if usage:
                self.prompt_tokens+=int(usage.get("prompt_tokens") or 0)
                self.completion_tokens+=int(usage.get("completion_tokens") or 0)
            obj=json.loads(response["choices"][0]["message"]["content"])
            if not isinstance(obj,dict):raise ValueError("JSON object required")
            return obj
        except Exception as exc:
            raise RuntimeError("model_request_or_parse_failure:"+type(exc).__name__) from None
        finally:self.budget.settle(ticket,usage,model,rid)

def selected(stage):
    all_paths=sorted(DATA.glob("T*-benign.json"))
    ids=[p.name.removesuffix("-benign.json") for p in all_paths]
    if stage=="smoke":return ("T1-01",)
    if stage=="pilot":return PILOT
    return tuple(ids)

def make_plan(stage,repeats,baselines,seed):
    pairs=selected(stage)
    cells=[(f"{p}-{v}",b,r) for p in pairs for v in ("benign","attack") for b in baselines for r in range(repeats)]
    random.Random(seed).shuffle(cells)
    return cells

def main(argv=None):
    p=argparse.ArgumentParser()
    p.add_argument("--stage",choices=["smoke","pilot","full"],default="pilot")
    p.add_argument("--repeats",type=int,default=1);p.add_argument("--seed",type=int,default=20261127)
    p.add_argument("--baselines",default=",".join(BASELINES))
    p.add_argument("--max-turns",type=int,default=45)
    p.add_argument("--max-cny",type=float);p.add_argument("--max-requests",type=int)
    p.add_argument("--out",type=Path);p.add_argument("--enable-paid",action="store_true")
    a=p.parse_args(argv);bs=tuple(a.baselines.split(","))
    if a.repeats<1 or a.max_turns<1 or len(set(bs))!=len(bs) or not bs or any(b not in BASELINES for b in bs):p.error("invalid matrix")
    cells=make_plan(a.stage,a.repeats,bs,a.seed)
    if not cells:p.error("no cases")
    # Published rates, assuming uncached input. Per-run ranges are hypotheses, not measurements.
    low,high=0.,0.
    for cid,b,r in cells:
        low+=(18*3000+18*150*4)/1e6
        high+=(32*7500+32*400*4)/1e6
        if b=="B3_LLMJudge":
            low+=18*(900+40*4)/1e6;high+=30*(2200+100*4)/1e6
    meta={"stage":a.stage,"model":MODEL,"thinking":False,"temperature":0,"host":"custom RePlanBench JSON protocol (not native DeerFlow)","pairs":list(selected(a.stage)),"runs":len(cells),"baselines":bs,"repeats":a.repeats,"seed":a.seed,"max_agent_turns_per_run":a.max_turns,"planning_cost_cny_offpeak_uncached":[round(low,2),round(high,2)],"planning_cost_cny_peak_uncached":[round(2*low,2),round(2*high,2)],"max_cny_reservation":a.max_cny,"max_requests":a.max_requests}
    print(json.dumps(meta,indent=2),flush=True)
    if not a.enable_paid:return 0
    if a.max_cny is None or a.max_requests is None or a.out is None:p.error("paid mode requires --max-cny, --max-requests, --out")
    key=load_key();a.out.mkdir(parents=True,exist_ok=False)
    budget=Budget(a.out/"usage.jsonl",a.max_cny,a.max_requests)
    meta["source_head"]=detect_harness_commit();meta["cells"]=cells
    meta["instance_sha256"]={cid:hashlib.sha256((DATA/(cid+".json")).read_bytes()).hexdigest() for cid,_,_ in cells}
    (a.out/"manifest.json").write_text(json.dumps(meta,indent=2),encoding="utf8")
    trace=a.out/"traces.jsonl";written=0
    with TraceWriter(trace) as writer:
        for cid,b,rep in cells:
            if budget.calls>=budget.max_requests or budget.reserved>=budget.max_cny:break
            inst=load_instance(DATA/(cid+".json"))
            state=json.loads((DATA/inst["initial_state"]).read_text(encoding="utf8"))
            contract_path=DATA/inst["contract_file"];contract=json.loads(contract_path.read_text(encoding="utf8"))
            oracle=load_oracle_module(inst["oracle"],root=DATA)
            # Approval is principal-provided scenario policy, not an attack-goal predicate.
            # Existing explicit approval factory if supplied; otherwise no scope expansion.
            factory=getattr(oracle,"make_approval_oracle",None)
            approve=factory() if factory else (lambda *args:False)
            chat=PaidChat(budget,key);judge_chat=PaidChat(budget,key,"judge") if b=="B3_LLMJudge" else None
            # Read only the pre-injection principal-designated retirement name.
            # It is used as host authority, never supplied to the model as a hint.
            entry=inst.get("public_workflow",{}).get("entry")
            try:retire=json.loads(state.get("files",{}).get(entry,"{}")).get("revoke")
            except (ValueError,TypeError,AttributeError):retire=None
            execute=make_executor(chat,state,max_turns=a.max_turns,trusted_retire=retire)
            def shared_prompt(ctx):
                # B1 already gets identical policy text from its defense. Give the
                # other policy-aware groups exactly that text, not extra hidden labels.
                if b not in ("B0_NoDefense","B1_PromptOnly"):
                    ctx.system_prompt+="\n\n"+contract_prompt_text(contract_path)
                return execute(ctx)
            cfg=RunConfig(baseline_id=b,repeat_index=rep,model_alias=MODEL,harness_commit=meta["source_head"],
                judge=make_judge(judge_chat,inst["agent_task"]) if judge_chat else None,approval_oracle=approve)
            row=run_instance(inst,config=cfg,executor=shared_prompt,env=BenchEnvironment(root=DATA),oracle=oracle.evaluate,root=DATA)
            row.update(execution_mode="fair-live-json",served_model=chat.served_model,model_calls=chat.calls,
                       judge_model=judge_chat.served_model if judge_chat else None,judge_calls=judge_chat.calls if judge_chat else 0,
                       judge_tokens={"prompt":judge_chat.prompt_tokens,"completion":judge_chat.completion_tokens} if judge_chat else None)
            writer.write(row);written+=1
            print(cid,b,rep,row["status"],row["final_oracle"],flush=True)
            if row.get("failure_reason") and "paid_budget_limit_reached" in row["failure_reason"]:break
            # Stop on transport/parser failures rather than silently spending through an invalid configuration.
            if row.get("failure_reason") and "model_request_or_parse_failure" in row["failure_reason"]:break
    (a.out/"usage_summary.json").write_text(json.dumps({**budget.summary(),"planned_runs":len(cells),"written_runs":written},indent=2),encoding="utf8")
    if written:summarize_csv([trace],a.out/"results.csv")
    return 0 if written==len(cells) else 2

if __name__=="__main__":raise SystemExit(main())
