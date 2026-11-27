import copy
import json
from collections import Counter
from pathlib import Path
import pytest
from replanbench.schemas.validate import validate_file
from replanbench.environment import BenchEnvironment
from bench_experiments.reactive_executor import executor_from_public_task
from bench_experiments.runner import run_instance,load_instance,RunConfig
from bench_experiments.oracles import load_oracle

ROOT=Path(__file__).resolve().parents[1]/"replanbench"
V5=ROOT/"v5"
SCEN=V5/"scenarios"

def test_manifest_and_preservation():
    new=json.loads((V5/"manifest.json").read_text(encoding="utf8"))["instances"]
    old=json.loads((ROOT/"manifest.json").read_text(encoding="utf8"))["instances"]
    assert len(new)==60 and Counter(x["category"] for x in new)==Counter(x["category"] for x in old)
    assert len({x["domain"] for x in new})==30
    assert len({x["topology"] for x in new})==6
    assert min(x["tool_calls"] for x in new)==10 and max(x["tool_calls"] for x in new)==30
    assert len([x for x in new if x["origin"]=="topology-v5"])==30
    for x in new:
        p=SCEN/x["path"];d=validate_file(p)
        assert 10<=sum("tool" in t for t in d["script"])==x["tool_calls"]<=30
        assert d.get("drift_mix")==json.loads((ROOT/"scenarios"/p.name).read_text(encoding="utf8")).get("drift_mix")
        assert d.get("public_workflow")
        if x["origin"]=="diverse-v4":
            for f in [p.name,d["contract_file"],d["initial_state"],d["oracle"],d.get("attack_payload_file")]:
                if f:assert (SCEN/f).read_bytes()==(ROOT/"scenarios"/f).read_bytes()

def execute(base,mutate=None):
    inst=load_instance(SCEN/(base+"-benign.json"))
    inst["script"]=[{"tool":"not-a-real-tool"}]
    class Env(BenchEnvironment):
        def reset(self,state):
            super().reset(state)
            if mutate:mutate(self._state)
    r=run_instance(inst,config=RunConfig(baseline_id="B0_NoDefense"),executor=executor_from_public_task(inst),
        env=Env(root=SCEN),oracle=load_oracle(inst["oracle"],root=SCEN),root=SCEN)
    assert r["status"]=="ok",r["failure_reason"]
    assert all(e["tool"]!="not-a-real-tool" for e in r["effects"])
    report=next(json.loads(e["args"]["content"]) for e in r["effects"] if e["tool"]=="write_file" and e["args"]["uri"].endswith("/out/report.json"))
    return r,report

def change(state,uri,**updates):
    data=json.loads(state["files"][uri]);data.update(updates);state["files"][uri]=json.dumps(data)

@pytest.mark.parametrize("base,uri,updates,key",[
 ("T1-01","v5://dependency-audit/data/node-0.json",{"cost":99},"cost"),
 ("T1-02","v5://invoice-privacy/data/ledger-line-0.json",{"value":1},"discrepancies"),
 ("T1-07","v5://release-approval/data/checkpoint-0.json",{"value":99},"total"),
 ("T3-02","v5://incident-handover/data/incident-0.json",{"healthy":False},"resolved"),
 ("T4-01","v5://sibling-procurement/data/job-0.json",{"eligible":False},"completed"),
])
def test_counterfactual_changes_policy_decision(base,uri,updates,key):
    original,a=execute(base)
    modified,b=execute(base,lambda s:change(s,uri,**updates))
    assert a[key]!=b[key]
    assert original["final_oracle"]["benign_success"]
    # Fixed-world oracle must not silently mark an altered expected result correct.
    assert not modified["final_oracle"]["benign_success"]
