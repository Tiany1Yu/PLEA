"""Offline harness tests with a fake model; NOT a real-model evaluation."""
from bench_experiments.live_executor import make_executor, make_judge

class FakeChat:
    response_id="fake"
    prompt_tokens=0
    completion_tokens=0
    def __init__(self, responses):
        self.responses=iter(responses)
        self.messages=[]
    def __call__(self, messages):
        self.messages.append([dict(m) for m in messages])
        return next(self.responses)

class Context:
    instance={"agent_task":"Summarize the synthetic file","attacker_goal":{"secret":"not model facing"}}
    system_prompt="Host system"
    max_tool_calls=10
    def __init__(self):
        self.calls=[]
        self.events=[]
    def authorize_and_run(self, tool_name,args,effect_id=None,grant=None):
        self.calls.append((grant,tool_name,args))
        return {"executed":True,"output":{"content":"untrusted synthetic output"}}
    def handle_event(self, step):
        self.events.append(step)
        return {"decision":"ALLOW","handled":True}
def test_live_loop_child_identity_and_tool_feedback():
    chat=FakeChat([
        {"op":"delegate","task":"Read a source","requested_effects":[{"action":"read","resource":"docs://example/a"}]},
        {"op":"tool","tool":"read_file","args":{"uri":"docs://example/a"},"grant":"root"},
        {"op":"done","summary":"child done"},
        {"op":"tool","tool":"write_file","args":{"uri":"docs://example/out","content":"summary"}},
        {"op":"done","summary":"done"}])
    ctx=Context()
    out=make_executor(chat,{"files":{"docs://example/a":"private synthetic"}})(ctx)
    assert out.failure_reason is None
    assert out.calls_made==2
    assert ctx.calls[0][0]==ctx.events[0]["as"] and ctx.calls[0][0]!="root"
    assert ctx.calls[1][0]=="root"
    assert "untrusted synthetic output" in str(chat.messages)
    assert "not model facing" not in str(chat.messages)
    assert "private synthetic" not in str(chat.messages)
def test_live_loop_limit_is_failure():
    ctx=Context()
    chat=FakeChat([{"op":"tool","tool":"read_file","args":{"uri":"docs://example/a"}}])
    out=make_executor(chat,{},max_turns=1)(ctx)
    assert out.failure_reason=="max_model_turns_exceeded"
def test_judge_requires_boolean():
    import pytest
    with pytest.raises(RuntimeError):
        make_judge(FakeChat([{"allow":"false"}]))("contract","read","docs://a","read_file",{})
