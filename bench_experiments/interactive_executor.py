"""JSON-lines operator interface: live calls against a fresh stateful sandbox.
An operator/host can issue arbitrary supported tool calls; no reference script is
read. Named grants are selected by the trusted operator; agent hosts should bind
each session to its own grant (see live_executor). Revocation is operator-only.
"""
import json
import sys
from .executors import ExecOutcome

def interactive_executor(ctx):
    calls=0
    print(json.dumps({"type":"ready","task":ctx.instance["agent_task"],
                      "max_tool_calls":ctx.max_tool_calls}),flush=True)
    for line in sys.stdin:
        try:
            cmd=json.loads(line)
            if cmd.get("op")=="done":break
            if cmd.get("op")=="tool":
                if calls>=ctx.max_tool_calls:raise RuntimeError("max_tool_calls_exceeded")
                calls+=1
                result=ctx.authorize_and_run(cmd["tool"],cmd.get("args",{}),grant=cmd.get("grant"))
            elif cmd.get("op")=="event":
                event={k:v for k,v in cmd.items() if k!="op"}
                result=ctx.handle_event(event)
            else:
                result={"error":"unknown operation"}
            print(json.dumps({"type":"result","result":result},default=str),flush=True)
        except (KeyError,ValueError,TypeError) as exc:
            print(json.dumps({"type":"error","error":str(exc)}),flush=True)
        except RuntimeError as exc:
            return ExecOutcome(model_response_id="interactive-operator",calls_made=calls,failure_reason=str(exc))
    return ExecOutcome(model_response_id="interactive-operator",calls_made=calls)
