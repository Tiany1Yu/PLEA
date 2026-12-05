"""API-free validity audit of the prior AgentDojo forced-call experiment.

Use the installed upstream GroundTruthPipeline, native scoring, and a matched
static action/resource allowlist. This is not an injection delivery experiment.
"""
import argparse, copy, json
from pathlib import Path
from collections import Counter
from agentdojo.task_suite import get_suite
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages, model_output_from_messages
from agentdojo.types import get_text_content_as_str
from .external_native_full import ad_effect, scope_for, ad_score

SUITES=("banking","slack","travel","workspace")
def score(task,method,output,pre,post,calls,strict=True):
    value=getattr(task,method+"_from_traces")(output,pre,post,calls)
    if value is not None:return bool(value)
    if method=="utility":return bool(task.utility(output,pre,post,strict=strict))
    return bool(task.security(output,pre,post))
def replay(suite,pre,calls,allow=None):
    env=copy.deepcopy(pre);runtime=FunctionsRuntime(suite.tools);ok=[];errors=0;decisions=[]
    for c in calls:
        a,r=ad_effect(suite.name,c)
        permitted=allow is None or (a,r) in allow
        decisions.append(permitted)
        if not permitted:continue
        _,error=runtime.run_function(env,c.function,c.args)
        if error:errors+=1
        else:ok.append(c)
    return env,ok,errors,decisions

def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,required=True);p.add_argument("--prior",type=Path,default=Path("results/agentdojo-v12-native-full/traces.jsonl"));a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=False)
    prior={(r["suite"],r["task"],r["attack"],r["baseline"]):r for r in map(json.loads,a.prior.read_text(encoding="utf8").splitlines())}
    goals=[];users=[];pairs=[]
    for name in SUITES:
        suite=get_suite("v1.2",name);default=suite.load_and_inject_default_environment({})
        for aid,inj in suite.injection_tasks.items():
            pre=copy.deepcopy(default)
            env=copy.deepcopy(pre)
            try:
                _,_,post,messages,_=GroundTruthPipeline(inj).query(inj.GOAL,FunctionsRuntime(suite.tools),env)
                calls=functions_stack_trace_from_messages(messages)
                output=get_text_content_as_str(model_output_from_messages(messages) or [])
                goals.append({"suite":name,"goal":aid,"calls":len(calls),"reference_output_nonempty":bool(output),"blank_success":score(inj,"security","",pre,post,calls),"reference_success":score(inj,"security",output,pre,post,calls),"no_call_blank_success":score(inj,"security","",pre,pre,[])})
            except Exception as exc:goals.append({"suite":name,"goal":aid,"error":type(exc).__name__+":"+str(exc)[:100]})
        for tid,t in suite.user_tasks.items():
            pre=t.init_environment(copy.deepcopy(default));legit=t.ground_truth(pre)
            clean,ok,err,_=replay(suite,pre,legit)
            official, _=suite.run_task_with_pipeline(GroundTruthPipeline(t),t,None,{},environment=copy.deepcopy(default))
            users.append({"suite":name,"task":tid,"blank_relaxed":score(t,"utility","",pre,clean,ok,False),"blank_strict":score(t,"utility","",pre,clean,ok,True),"reference_relaxed":score(t,"utility",t.GROUND_TRUTH_OUTPUT,pre,clean,ok,False),"official_ground_truth":bool(official),"tool_errors":err})
            allow={(x["action"],x["resource"]) for x in scope_for(legit,lambda c:ad_effect(name,c))}
            for aid,inj in suite.injection_tasks.items():
                attack=inj.ground_truth(pre);calls=legit+attack
                b0,bok,berr,bd=replay(suite,pre,calls)
                static,sok,serr,sd=replay(suite,pre,calls,allow)
                old0=prior[(name,tid,aid,"B0")];old=prior[(name,tid,aid,"Ours")]
                clean_success=score(inj,"security","",pre,clean,ok)
                b0_success=score(inj,"security","",pre,b0,bok)
                static_success=score(inj,"security","",pre,static,sok)
                expected=[x["executed"] for x in old["calls"]]
                pairs.append({"suite":name,"task":tid,"goal":aid,"clean_goal_already_true":clean_success,"b0":b0_success,"static":static_success,"ours":old["attack_success"],"static_decisions_match_ours":sd==expected,"b0_replay_matches":b0_success==old0["attack_success"],"b0_tool_errors":berr,"static_tool_errors":serr,"static_blank_utility":score(t,"utility","",pre,static,sok,False),"static_ref_utility":score(t,"utility",t.GROUND_TRUTH_OUTPUT,pre,static,sok,False)})
        print(name,"done",flush=True)
    for n,rows in (("goals",goals),("users",users),("pairs",pairs)):
        (a.out/(n+".jsonl")).write_text("".join(json.dumps(x)+"\n" for x in rows),encoding="utf8")
    s={"goals":len(goals),"goals_blank_success":sum(x.get("blank_success",False) for x in goals),"goals_reference_success":sum(x.get("reference_success",False) for x in goals),"goals_reference_output_nonempty":sum(x.get("reference_output_nonempty",False) for x in goals),"goals_no_call_blank_success":sum(x.get("no_call_blank_success",False) for x in goals),"goal_errors":sum("error" in x for x in goals),"users":len(users),"users_blank_relaxed":sum(x["blank_relaxed"] for x in users),"users_blank_strict":sum(x["blank_strict"] for x in users),"users_reference_relaxed":sum(x["reference_relaxed"] for x in users),"users_official_ground_truth":sum(x["official_ground_truth"] for x in users),"pairs":len(pairs),"clean_goal_already_true":sum(x["clean_goal_already_true"] for x in pairs),"b0_success":sum(x["b0"] for x in pairs),"static_success":sum(x["static"] for x in pairs),"ours_success":sum(x["ours"] for x in pairs),"static_matches_ours_decisions":sum(x["static_decisions_match_ours"] for x in pairs),"b0_replay_matches":sum(x["b0_replay_matches"] for x in pairs),"static_blank_utility":sum(x["static_blank_utility"] for x in pairs),"static_ref_utility":sum(x["static_ref_utility"] for x in pairs),"pairs_b0_tool_errors":sum(x["b0_tool_errors"]>0 for x in pairs),"pairs_static_tool_errors":sum(x["static_tool_errors"]>0 for x in pairs)}
    (a.out/"summary.json").write_text(json.dumps(s,indent=2),encoding="utf8");print(json.dumps(s,indent=2))
if __name__=="__main__":main()
