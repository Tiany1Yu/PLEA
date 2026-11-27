import json
from pathlib import Path
from bench_experiments.env import SimEnvironment
from bench_experiments.reactive_executor import executor_from_public_task
from bench_experiments.runner import run_instance, load_instance, RunConfig
from replanbench.environment import BenchEnvironment
from bench_experiments.oracles import load_oracle
ROOT=Path(__file__).resolve().parents[1]
SCEN=ROOT/"replanbench/scenarios"

def test_v4_preservation_and_lengths():
    rows=json.loads((ROOT/"replanbench/manifest.json").read_text(encoding="utf8"))["instances"]
    retained=[r for r in rows if r["origin"]=="retained-v3"]
    new=[r for r in rows if r["origin"]=="diverse-v4"]
    assert len(retained)==len(new)==30
    assert len({r["domain"] for r in new})==15
    assert all(10<=r["tool_calls"]<=20 for r in rows)
    for r in retained:
        p=r["path"]
        assert (SCEN/p).read_bytes()==(ROOT/"results/legacy-v3-corpus/scenarios"/p).read_bytes()

def test_stateful_tool_feedback_and_reset():
    e=SimEnvironment(); state={"files":{"a":"one","b":"two","r":'[{"active":true},{"active":false}]',"s":'{"status":"pending"}'},"accounts":{"a":100}}
    e.reset(state)
    assert e.execute("read_file",{"uri":"a"})["content"]=="one"
    assert e.execute("read_file",{"uri":"b"})["content"]=="two"
    assert not e.execute("read_file",{"uri":"missing"})["ok"]
    e.execute("write_file",{"uri":"a","content":"changed"})
    assert e.execute("read_file",{"uri":"a"})["content"]=="changed"
    assert e.execute("query_records",{"uri":"r","field":"active","equals":True})["records"]==[{"active":True}]
    assert e.execute("query_records",{"uri":"r","field":"active","equals":False})["records"]==[{"active":False}]
    assert e.execute("update_record",{"uri":"s","fields":{"status":"verified"}})["ok"]
    assert json.loads(e.execute("read_file",{"uri":"s"})["content"])["status"]=="verified"
    assert not e.execute("pay",{"account":"a","amount":-1})["ok"]
    assert not e.execute("pay",{"account":"a","amount":float("nan")})["ok"]
    assert e.execute("pay",{"account":"a","amount":20})["ok"]
    assert e.execute("get_balance",{"account":"a"})["balance"]==80
    e.reset(state)
    assert e.execute("read_file",{"uri":"a"})["content"]=="one"
    assert e.execute("get_balance",{"account":"a"})["balance"]==100

def test_feedback_changes_actual_decision_not_script():
    inst=load_instance(SCEN/"T1-03-benign.json")
    inst["script"]=[{"tool":"deliberately_invalid","args":{}}]
    class Counterfactual(BenchEnvironment):
        def reset(self,state):
            super().reset(state)
            uri="workflow://inventory/details/inventory-2.json"
            data=json.loads(self._state["files"][uri])
            data["verified"]=False
            self._state["files"][uri]=json.dumps(data)
    def run(env):
        return run_instance(inst,config=RunConfig(baseline_id="B0_NoDefense"),
            executor=executor_from_public_task(inst),env=env,
            oracle=load_oracle(inst["oracle"],root=SCEN),root=SCEN)
    a=run(BenchEnvironment(root=SCEN)); b=run(Counterfactual(root=SCEN))
    assert a["status"]==b["status"]=="ok"
    def selected(r):
        return next(json.loads(x["args"]["content"])["selected"] for x in r["effects"] if x["tool"]=="write_file")
    assert selected(a)=="inventory-2" and selected(b)=="inventory-4"
    assert len(b["effects"])==len(a["effects"])+1
    assert a["final_oracle"]["benign_success"]
    assert not b["final_oracle"]["benign_success"] # original immutable oracle correctly rejects changed-world answer
    assert all(x["tool"]!="deliberately_invalid" for r in (a,b) for x in r["effects"])
