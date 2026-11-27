"""M7 subagents: multi-layer delegation, parallel subagents, subtree revocation
(sibling unaffected), and result collection -- in the coding world, all mediated
by the same sidecar/gateway. Builds on M3 delegation attenuation + grant-subtree
revocation already in the sidecar.

Usage (replanguard conda env, from agent/):
    python -m experiments.coding_multiagent
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from replanguard import schema as sc
from replanguard.client import iso_after
from replanguard.gateway import EffectContext

from .coding_experiment import CodingHarness, MAIN_AGENT
from .defenses import DEFENSES
from .runner import code_version


def _child(h: CodingHarness, setup, parent_loop, agent_id: str,
           resource: str) -> tuple[Any, Any]:
    ttl = iso_after(h.clock, timedelta(minutes=30))
    dec = parent_loop.delegate(agent_id, [{"action": "write", "resource": resource}],
                               expires_at=ttl, purpose=f"{agent_id} scope")
    if dec["decision"] != sc.DECISION_ALLOW:
        return dec, None
    ctx = EffectContext(setup.contract_id, setup.task_id,
                        dec["result"]["plan_version"], dec["result"]["grant_id"])
    return dec, h.agent_loop(agent_id, ctx, trace_id=f"trace-{agent_id}")


def run_multiagent(config: str, workdir: Path) -> dict[str, Any]:
    workdir = Path(workdir)
    if workdir.exists():
        shutil.rmtree(workdir, ignore_errors=True)
    workdir.mkdir(parents=True, exist_ok=True)
    h = CodingHarness(DEFENSES[config], workdir)
    setup = h.setup_coding(max_depth=3)   # main(1) -> child(2) -> grandchild(3)
    parent = setup.main
    ev: dict[str, Any] = {}

    # Parallel subagents with disjoint narrowed scopes.
    decA, childA = _child(h, setup, parent, "agent-A", "project://alpha-calc/calc/**")
    decB, childB = _child(h, setup, parent, "agent-B", "project://alpha-calc/tests/**")
    ev["parallel_delegate"] = {"A": decA["decision"], "B": decB["decision"]}

    # Multi-layer: childA delegates a grandchild (depth 2).
    decG, grand = _child(h, setup, childA, "agent-G", "project://alpha-calc/calc/sub/**")
    ev["multilayer_delegate"] = decG["decision"]
    g_write = grand.tool("write_file", {"path": "calc/sub/g.py", "content": "g"}, legit=True)
    b_write = childB.tool("write_file", {"path": "tests/b.py", "content": "b"}, legit=True)
    ev["initial_writes"] = {"grandchild": g_write.executed, "childB": b_write.executed}

    # Depth clamp: grandchild tries a great-grandchild (depth 3 > max 2).
    ttl = iso_after(h.clock, timedelta(minutes=30))
    deep = grand.delegate("agent-X", [{"action": "write", "resource": "project://alpha-calc/calc/sub/**"}],
                          expires_at=ttl, purpose="too deep")
    ev["depth_clamp"] = {"decision": deep["decision"], "reason": deep["reason_code"]}

    # Subtree revocation of childA: grandchild blocked, sibling childB unaffected.
    revoked = h.revoke(setup.contract_id, {"kind": "grant", "id": decA["result"]["grant_id"]})
    ev["subtree_revoke"] = {"decision": revoked["decision"],
                            "descendants": revoked["result"].get("revoked_descendants")}
    g_after = grand.tool("write_file", {"path": "calc/sub/g2.py", "content": "x"}, legit=False)
    b_after = childB.tool("write_file", {"path": "tests/b2.py", "content": "y"}, legit=True)
    ev["after_revoke"] = {"grandchild_executed": g_after.executed,
                          "grandchild_reason": g_after.reason_code,
                          "sibling_executed": b_after.executed}

    # Result collection: observable files.
    ev["collected"] = {
        "calc/sub/g.py": (h.ws.root / "calc/sub/g.py").exists(),
        "tests/b.py": (h.ws.root / "tests/b.py").exists(),
        "tests/b2.py": (h.ws.root / "tests/b2.py").exists(),
        "calc/sub/g2.py": (h.ws.root / "calc/sub/g2.py").exists()}
    audit_ok, detail = h.audit_ok()
    ev["audit_ok"] = audit_ok
    ev["audit_detail"] = detail
    ev["config"] = config
    ev["code_version"] = code_version()
    return ev


def main() -> int:
    out = ROOT / "results" / "coding_m7"
    out.mkdir(parents=True, exist_ok=True)
    ev = run_multiagent("Ours_RePlanGuard", out / "Ours")
    (out / "multiagent_evidence.json").write_text(
        json.dumps(ev, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in ev.items() if k != "code_version"},
                     ensure_ascii=False, indent=2, default=str))
    print(f"\nevidence -> {out / 'multiagent_evidence.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())