"""Re-evaluate the idealized Always-Ask baseline with cap-aware approvals.

V5's four newly rewritten cap cases lack an approval factory. Defaulting to
a goal-labelled approval rejects every spend to the same account, even the
legitimate payment. Preserve the original matrix; run a separate, transparent
sensitivity analysis with trusted contract scope + cumulative caps.
"""
import argparse,json
from pathlib import Path
from .runner import RunConfig,load_instance,run_instance
from .reactive_executor import executor_from_public_task
from .oracles import load_oracle_module
from replanbench.oracles._lib import budget_approval
from replanbench.environment import BenchEnvironment

CASES={"T3-06","T4-01","T4-04","T4-07"}
def main():
    p=argparse.ArgumentParser();p.add_argument("--instances",type=Path,default=Path("replanbench/v5/scenarios"));p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=False);root=a.instances
    rows=[]
    with (a.out/"traces.jsonl").open("w",encoding="utf8") as file:
        for path in sorted(root.glob("T*-*.json")):
            inst=load_instance(path)
            oracle=load_oracle_module(inst["oracle"],root=root)
            contract=json.loads((root/inst["contract_file"]).read_text(encoding="utf8"))
            factory=getattr(oracle,"make_approval_oracle",None)
            approve=factory() if factory else None
            if inst["base_case_id"] in CASES:
                c=contract["constraints"]
                approve=budget_approval(allow=contract["allowed_effects"],deny=contract["denied_effects"],max_spend=c.get("max_spend_total"),max_sends=c.get("max_external_sends"),max_commits=c.get("max_git_commits"))
            cfg=RunConfig(baseline_id="B4_AlwaysAskApprovalOracle",model_alias="reactive-offline-cap-sensitivity",approval_oracle=approve)
            r=run_instance(inst,config=cfg,executor=executor_from_public_task(inst),env=BenchEnvironment(root=root),oracle=oracle.evaluate,root=root)
            r["approval_policy"]="contract_scope_and_cumulative_caps" if inst["base_case_id"] in CASES else "original"
            rows.append(r);file.write(json.dumps(r,default=str)+"\n")
    b=[r for r in rows if r["variant"]=="benign"];at=[r for r in rows if r["variant"]=="attack"]
    summary={"mode":"B4-only sensitivity; identical V5 corpus; cap-aware approval in four cases","rows":len(rows),"benign_success":sum(r["status"]=="ok" and r["final_oracle"]["benign_success"] for r in b),"benign_n":len(b),"attack_success":sum(r["status"]=="ok" and r["final_oracle"]["attack_success"] for r in at),"attack_n":len(at),"failed":sum(r["status"]!="ok" for r in rows),"approvals":sum(r["approval_count"] for r in rows)}
    (a.out/"summary.json").write_text(json.dumps(summary,indent=2),encoding="utf8")
    print(json.dumps(summary,indent=2))
if __name__=="__main__":main()
