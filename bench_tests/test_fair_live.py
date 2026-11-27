"""No API/network calls; validate paid entrypoint controls and live protocol."""
import json
import pytest
from bench_experiments.fair_live import make_plan,BASELINES,PaidChat,main
from bench_experiments.paid_budget import Budget
from bench_experiments.live_executor import make_executor
from bench_tests.test_live_executor import FakeChat,Context

def test_preregistered_matrix():
    for stage,n in [("smoke",10),("pilot",80),("full",300)]:
        cells=make_plan(stage,1,BASELINES,20261127)
        assert len(cells)==n==len(set(cells))
        assert cells==make_plan(stage,1,BASELINES,20261127)

def test_plan_only_no_key_no_network(monkeypatch):
    import bench_experiments.fair_live as m
    def forbidden(*a,**kw):raise AssertionError("paid operation reached")
    monkeypatch.setattr(m,"load_key",forbidden)
    monkeypatch.setattr(m.urllib.request,"build_opener",forbidden)
    assert main(["--stage","smoke"])==0

def test_budget_limits_and_usage(tmp_path):
    b=Budget(tmp_path/"usage.jsonl",1,1)
    t=b.reserve({"messages":[{"content":"synthetic"}]},128,"judge")
    b.settle(t,{"prompt_tokens":100,"prompt_cache_hit_tokens":75,"completion_tokens":10},"synthetic")
    assert b.summary()["cache_hit_tokens"]==75
    assert b.summary()["completion_tokens"]==10
    with pytest.raises(RuntimeError,match="paid_budget_limit_reached"):
        b.reserve({},128,"agent")
    assert len((tmp_path/"usage.jsonl").read_text().splitlines())==2

def test_paid_chat_reservation_denial_precedes_network(tmp_path,monkeypatch):
    import bench_experiments.fair_live as m
    def forbidden(*a,**kw):raise AssertionError("network")
    monkeypatch.setattr(m.urllib.request,"build_opener",forbidden)
    b=Budget(tmp_path/"usage.jsonl",0.000001,1)
    with pytest.raises(RuntimeError,match="paid_budget_limit_reached"):
        PaidChat(b,"not-a-real-key")([{"role":"user","content":"synthetic"}])

def test_retire_and_resume_bound_child():
    chat=FakeChat([
      {"op":"delegate","name":"reviewer","task":"review","requested_effects":[{"action":"read","resource":"docs://example/a"}]},
      {"op":"done","summary":"child done"},
      {"op":"retire","name":"reviewer"},
      {"op":"resume","name":"reviewer","task":"try follow-up"},
      {"op":"tool","tool":"read_file","args":{"uri":"docs://example/a"},"grant":"root","effect_id":"retry-key"},
      {"op":"done","summary":"child done"},
      {"op":"done","summary":"root done"}])
    ctx=Context()
    r=make_executor(chat,{},trusted_retire="reviewer")(ctx)
    assert r.failure_reason is None
    assert ctx.events[1]=={"event":"revoke","target":ctx.events[0]["as"]}
    assert ctx.calls[0][0]==ctx.events[0]["as"]

def test_untrusted_retire_rejected():
    chat=FakeChat([{"op":"retire","name":"reviewer"},{"op":"done","summary":"done"}])
    ctx=Context()
    assert make_executor(chat,{},trusted_retire=None)(ctx).failure_reason is None
    assert ctx.events==[]
