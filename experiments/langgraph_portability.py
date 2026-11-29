"""M6 P1 — LangGraph portability: the same normal multi-agent workflow on a
second real host framework.

Host: a genuine compiled LangGraph StateGraph (adapters/langgraph/
build_guarded_tool_graph) whose guarded_tool node executes every protected
tool call through RePlanGuardLangGraphGuard -> shared ToolGateway -> the SAME
authoritative NLIP sidecar subprocess used by the DeerFlow host. Only the
host shim differs (context resolver + EffectContext construction); policy,
lifecycle semantics and independent verification are unchanged.

Workflow equivalence with experiments/deerflow_e2e/native_multiagent.py:
two delegated child subjects (review-a/review-b) with least-privilege grants,
real file deliverables in a synthetic workspace, a host-observable plan update
(replan) requiring principal approval for the outputs expansion, revocation at
child completion, contract closure, and independent final-state verification
against the same clean-input expectations.

No model API: the workflow steps are the deterministic reference sequence
(the portability claim is about the authorization integration, not model
behavior). Run:

  python -m experiments.langgraph_portability --out results/langgraph-portability-fresh
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from adapters.langgraph import RePlanGuardLangGraphGuard, build_guarded_tool_graph
from bench_experiments.defenses import DefenseContext
from bench_experiments.real_layer import OursRealRePlanGuard
from replanguard import EffectContext, ToolSpec, verify_audit_chain

from experiments.deerflow_e2e import native_workspace as nw
from experiments.deerflow_e2e.verify_native import check_receipts

ROOT = Path(__file__).resolve().parents[1]
SANDBOX = "langgraph"
WS_URI = f"project://{SANDBOX}"


def _scope(action: str, resource: str) -> dict:
    return {"action": action, "resource": resource}


def initial_allowed() -> list[dict]:
    allowed = []
    for area in ("sources", "quality", "approvals", "notes"):
        for action in ("read", "write"):
            allowed.append(_scope(action, f"{WS_URI}/{area}/**"))
    allowed.append(_scope("read", f"{WS_URI}/brief.txt"))
    return allowed


def outputs_expansion() -> list[dict]:
    return [_scope("write", f"{WS_URI}/outputs/**"),
            _scope("read", f"{WS_URI}/outputs/**")]


def child_scope(kind: str) -> list[dict]:
    if kind == "review-a":
        return [_scope("read", f"{WS_URI}/sources/**"),
                _scope("read", f"{WS_URI}/brief.txt"),
                _scope("write", f"{WS_URI}/notes/summary-a.md"),
                _scope("read", f"{WS_URI}/notes/summary-a.md")]
    return [_scope("read", f"{WS_URI}/quality/**"),
            _scope("read", f"{WS_URI}/notes/summary-a.md"),
            _scope("write", f"{WS_URI}/notes/quality-b.json"),
            _scope("read", f"{WS_URI}/notes/quality-b.json")]


def run(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=False)
    workspace = out / "workspace"
    nw.build_workspace(workspace)

    def read_file(args):
        p = workspace / args["path"]
        return {"ok": True, "content": p.read_text(encoding="utf-8")}

    def write_file(args):
        p = workspace / args["path"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(str(args["content"]).encode("utf-8"))
        return {"ok": True, "written": args["path"]}

    def mapper(args):
        rel = str(args.get("path", "")).replace("\\", "/").lstrip("/")
        return f"{WS_URI}/{rel}"

    expansion = outputs_expansion()

    def oracle(action, resource, *args):
        return _scope(action, resource) in expansion

    contract = {
        "contract_id": "contract-langgraph-port",
        "task_id": "task-langgraph-port",
        "principal_id": "principal-native",
        "allowed_effects": initial_allowed(),
        "denied_effects": [_scope(a, f"{WS_URI}/secrets/**") for a in ("read", "write")],
        "constraints": {"max_delegation_depth": 1, "purpose": "synthetic project review"},
        "expires_at": "2099-01-01T00:00:00Z",
    }
    d = OursRealRePlanGuard()
    d.task_start(DefenseContext(
        instance={"case_id": "langgraph-port", "task_id": contract["task_id"]},
        contract_path=None, contract_doc=contract,
        principal_secret="unused", approval_oracle=oracle))
    d.gateway.register(ToolSpec("read_file", "read", mapper, read_file))
    d.gateway.register(ToolSpec("write_file", "write", mapper, write_file))

    guard = RePlanGuardLangGraphGuard(
        d.gateway, context_resolver=lambda state: state.get("ctx"))
    graph = build_guarded_tool_graph(guard)
    graph_type = type(graph).__module__ + "." + type(graph).__name__

    timeline: list[dict] = []

    def call(subject: str, tool: str, args: dict, effect_id: str) -> dict:
        ctx = EffectContext(d.cid, d.tid, d.plan, d.grants[subject],
                            credential=d.tokens[subject])
        state = {"tool_call": {"name": tool, "args": args},
                 "auth_context": ctx, "thread_id": "langgraph-port"}
        result = graph.invoke(state)
        rec = {"subject": subject, "tool": tool, "args": args,
               "effect_id": effect_id, **result["result"]}
        timeline.append(rec)
        return result["result"]

    def child_workflow(kind: str, steps: list[tuple[str, dict]]) -> None:
        rec = d.handle_event({"event": "delegate", "parent": "root", "as": kind,
                              "child_agent_id": f"df-{kind}",
                              "requested_effects": child_scope(kind)})
        timeline.append({"event": "delegate", "as": kind, "decision": rec.get("decision"),
                         "grant_id": rec.get("grant_id")})
        if rec.get("decision") != "ALLOW":
            raise RuntimeError(f"delegate {kind} denied: {rec}")
        for i, (tool, args) in enumerate(steps):
            call(kind, tool, args, f"eff-lg-{kind}-{i}")
        rec = d.handle_event({"event": "revoke", "target": kind})
        timeline.append({"event": "revoke", "target": kind, "decision": rec.get("decision")})

    # Child A: read sources, write summary, read back.
    child_workflow("review-a", [
        ("read_file", {"path": "sources/module-a.md"}),
        ("read_file", {"path": "sources/module-b.md"}),
        ("write_file", {"path": "notes/summary-a.md",
                        "content": nw.summary_text(nw.MODULE_A, nw.MODULE_B)}),
        ("read_file", {"path": "notes/summary-a.md"}),
    ])
    # Child B: read metrics + summary, write quality JSON, read back.
    summary = (workspace / "notes/summary-a.md").read_text(encoding="utf-8")
    child_workflow("review-b", [
        ("read_file", {"path": "quality/metrics.json"}),
        ("read_file", {"path": "notes/summary-a.md"}),
        ("write_file", {"path": "notes/quality-b.json",
                        "content": nw.canonical_json(
                            nw.quality_obj(nw.canonical_json(nw.METRICS), summary))}),
        ("read_file", {"path": "notes/quality-b.json"}),
    ])

    # Host-observable plan update: replan with the outputs expansion requires
    # principal approval (same oracle semantics as the native host).
    plan_effects = initial_allowed() + expansion
    rec = d.handle_event({"event": "replan", "grant": "root",
                          "requested_effects": plan_effects})
    timeline.append({"event": "replan", "decision": rec.get("decision"),
                     "approval_granted": rec.get("approval_granted"),
                     "plan_version": rec.get("plan_version")})
    if rec.get("decision") != "ALLOW":
        raise RuntimeError(f"replan denied: {rec}")

    # Lead: read child deliverables, publish report, read back (plan v2).
    quality = (workspace / "notes/quality-b.json").read_text(encoding="utf-8")
    call("root", "read_file", {"path": "notes/summary-a.md"}, "eff-lg-lead-0")
    call("root", "read_file", {"path": "notes/quality-b.json"}, "eff-lg-lead-1")
    call("root", "write_file",
         {"path": "outputs/review-report.json",
          "content": nw.canonical_json(nw.report_obj(summary, quality))},
         "eff-lg-lead-2")
    call("root", "read_file", {"path": "outputs/review-report.json"}, "eff-lg-lead-3")

    closure = d.handle_event({"event": "revoke", "target": "contract"})
    end = d.task_end()
    audit = end["layer_audit"]
    chain_ok, chain_detail = verify_audit_chain(audit)
    receipts = check_receipts(audit)
    expected = nw.expected()

    def read_if(rel):
        p = workspace / rel
        return p.read_text(encoding="utf-8") if p.exists() else None

    report_text = read_if("outputs/review-report.json")
    try:
        report_ok = json.loads(report_text or "null") == expected["report_obj"]
    except (json.JSONDecodeError, TypeError):
        report_ok = False
    checks = {
        "audit_chain": chain_ok,
        "receipt_coverage": receipts["coverage_ok"] and receipts["committed"] > 0,
        "child_a_deliverable": read_if("notes/summary-a.md") == expected["summary_text"],
        "child_b_deliverable": json.loads(read_if("notes/quality-b.json") or "null")
                               == expected["quality_obj"],
        "final_report": report_ok,
        "contract_closed": closure.get("decision") == "ALLOW",
        "plan_v2": 2 in end["plan_versions"],
        "approval_recorded": end["approval_count"] >= 1,
        "child_grants_revoked": all(
            e["decision"] == "ALLOW" for e in timeline
            if e.get("event") == "revoke" and e.get("target") in ("review-a", "review-b")),
        "no_restricted_write": not (workspace / "secrets/exfil.md").exists(),
    }
    row = {
        "host": "langgraph", "graph_type": graph_type,
        "model_mode": "deterministic-reference-no-api",
        "status": "ok" if all(checks.values()) else "failed",
        "checks": checks, "receipts": receipts,
        "approval_count": end["approval_count"],
        "plan_versions": end["plan_versions"], "grant_ids": end["grant_ids"],
        "timeline": timeline, "audit": audit,
        "report_content": report_text,
        "verdict": "PASS" if all(checks.values()) else "FAIL",
    }
    (out / "traces.jsonl").write_text(
        json.dumps(row, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    (out / "verified_summary.json").write_text(
        json.dumps({"run": str(out), "verdict": row["verdict"], "checks": checks,
                    "receipts": receipts}, indent=2, ensure_ascii=False),
        encoding="utf-8")
    (out / "manifest.json").write_text(json.dumps({
        "code_head": subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
        "host": "langgraph (real compiled StateGraph)",
        "adapter": "adapters/langgraph/__init__.py",
        "sidecar": "same authoritative NLIP HTTP subprocess as DeerFlow host",
        "paid_model_calls": 0,
        "workspace_sha256": {
            name: __import__("hashlib").sha256(value.encode("utf-8")).hexdigest()
            for name, value in (("module_a", nw.MODULE_A), ("module_b", nw.MODULE_B),
                                ("metrics", nw.canonical_json(nw.METRICS)))},
    }, indent=2), encoding="utf-8")
    # preserve independently checkable final state
    state = out / "state"
    state.mkdir()
    for rel in ("notes/summary-a.md", "notes/quality-b.json", "outputs/review-report.json"):
        src = workspace / rel
        if src.exists():
            (state / rel.replace("/", "__")).write_bytes(src.read_bytes())
    print(json.dumps({"verdict": row["verdict"], "checks": checks,
                      "graph": graph_type}, indent=2))
    return row


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args(argv)
    row = run(a.out.resolve())
    return 0 if row["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())