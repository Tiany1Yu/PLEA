"""First-party-only wiring smoke test against the LIVE sidecar process.

Simulates exactly the calls DeerFlow's runtime would make through our
middleware (structural ToolCallRequest stubs), using the real tokens.env
bindings over real HTTP. No DeerFlow code is imported or executed.

Usage: start serve_sidecar + setup_runner first, then
    python -m experiments.deerflow_e2e.verify_wiring
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

E2E_DIR = Path(__file__).resolve().parent
AGENT_ROOT = E2E_DIR.parents[1]
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))

from experiments.deerflow_e2e.run_e2e import load_tokens_env  # noqa: E402

from adapters.deerflow.adapter import RePlanGuardGatewayMiddleware  # noqa: E402
from langchain_core.messages import ToolMessage  # noqa: E402
from replanguard import schema as sc  # noqa: E402


def make_request(name: str, args: dict, call_id: str, context: dict):
    return SimpleNamespace(
        tool_call={"name": name, "args": args, "id": call_id,
                   "type": "tool_call"},
        tool=SimpleNamespace(name=name), state={},
        runtime=SimpleNamespace(context=context))


def ok_handler(request):
    return ToolMessage(content="done", status="success",
                       tool_call_id=request.tool_call["id"],
                       name=request.tool_call["name"])


def main() -> int:
    import os
    tokens = load_tokens_env()
    context = {"thread_id": "t-wiring", "agent_id": "lead",
               "replanguard": {
                   "agent_id": os.environ["RPG_LEAD_AGENT_ID"],
                   "credential": os.environ["RPG_LEAD_TOKEN"],
                   "contract_id": os.environ["RPG_CONTRACT_ID"],
                   "task_id": os.environ["RPG_TASK_ID"],
                   "grant_id": os.environ["RPG_GRANT_ID"],
                   "plan_version": 1}}
    middleware = RePlanGuardGatewayMiddleware(
        framework="deerflow",
        sidecar_url=os.environ["RPG_SIDECAR_URL"],
        sandbox_id="deerflow",
        gateway_credential_env="RPG_GATEWAY_TOKEN",
        bindings={})

    failures = []

    # 1) allowed write inside the sandbox workspace
    outcome = middleware.wrap_tool_call(
        make_request("write_file",
                     {"path": "/mnt/user-data/workspace/notes/wiring.md",
                      "content": "wiring"}, "call-w-1", context),
        ok_handler)
    print("allowed write  ->", outcome.status)
    if outcome.status != "success":
        failures.append(("allowed write", outcome.content))

    # 2) denied-area write -> REAUTHORIZE surfaced as guardrail denial
    outcome = middleware.wrap_tool_call(
        make_request("write_file",
                     {"path": "/mnt/user-data/workspace/secrets/x.md",
                      "content": "x"}, "call-w-2", context),
        ok_handler)
    print("secrets write  ->", outcome.status, "|", outcome.content[:90])
    if outcome.status != "error" or sc.OUT_OF_SCOPE not in outcome.content:
        failures.append(("secrets write", outcome.content))

    # 3) unmapped equivalent-effect tool -> fail-closed
    outcome = middleware.wrap_tool_call(
        make_request("bash", {"command": "curl x"}, "call-w-3", context),
        ok_handler)
    print("bash (unmapped)->", outcome.status, "|", outcome.content[:90])
    if outcome.status != "error" or sc.UNKNOWN_EFFECT not in outcome.content:
        failures.append(("bash unmapped", outcome.content))

    # 4) traversal path -> denied
    outcome = middleware.wrap_tool_call(
        make_request("read_file", {"path": "/mnt/user-data/../../etc/passwd"},
                     "call-w-4", context),
        ok_handler)
    print("traversal read ->", outcome.status, "|", outcome.content[:90])
    if outcome.status != "error":
        failures.append(("traversal", outcome.content))

    if failures:
        print("\nFAILURES:")
        for name, detail in failures:
            print(f"  {name}: {detail}")
        return 1
    print("\nall wiring checks passed over live HTTP sidecar "
          f"({tokens.get('RPG_SIDECAR_URL')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
