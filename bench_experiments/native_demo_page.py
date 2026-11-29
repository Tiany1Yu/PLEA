"""Server-side evidence page for the native multi-agent workflow (M6 demo).

Renders one run directory (traces.jsonl + verified_summary.json + state/) into
a self-contained HTML page: contract and resources, the real grant tree, the
authorization lifecycle timeline, child task terminal evidence, effect/receipt
pairing, final deliverables and the independent verifier verdict. Everything
shown is read from the run's primary records; nothing is synthesized.
"""

from __future__ import annotations

import html
import json
from pathlib import Path


def _esc(value) -> str:
    return html.escape(str(value))


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
                   for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_native_page(run_dir: Path, note: str, label: str | None = None) -> str:
    rows = [json.loads(line) for line in
            (run_dir / "traces.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
    row = next((r for r in rows if r.get("label") == label), rows[0])
    verified = {}
    vpath = run_dir / "verified_summary.json"
    if vpath.exists():
        v = json.loads(vpath.read_text(encoding="utf-8"))
        verified = next((x for x in v.get("rows", [])
                         if x.get("label") == row.get("label")), {})
    audit = row.get("audit") or []
    state = run_dir / "state" / str(row.get("label"))

    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>Native Multi-Agent Evidence</title><style>",
        "body{font:15px/1.5 system-ui;max-width:1100px;margin:30px auto;padding:18px;"
        "background:#f3f6fa;color:#152239}h1{font-size:30px}h2{font-size:19px;margin-top:28px}"
        "table{border-collapse:collapse;width:100%;background:white;font-size:13px}"
        "th,td{border:1px solid #d5dfeb;padding:6px 8px;text-align:left;vertical-align:top}"
        "th{background:#e8eef6}code,pre{font-family:ui-monospace,monospace;font-size:12px}"
        "pre{background:white;border:1px solid #d5dfeb;padding:10px;overflow-x:auto}"
        ".badge{display:inline-block;padding:3px 10px;border-radius:10px;font-weight:600}"
        ".pass{background:#d9f2e3;color:#116339}.fail{background:#fde2e2;color:#8b1a1a}"
        ".note{background:#fff8e1;border:1px solid #e6d9a8;padding:10px;border-radius:8px}"
        "</style></head><body>",
        "<p><a href='/'>← Reviewer cockpit</a></p>",
        "<h1>Native multi-agent workflow · evidence</h1>",
        f"<p class='note'>{_esc(note)}</p>",
    ]
    verdict = verified.get("verdict", row.get("status", "?"))
    badge = "pass" if verdict == "PASS" else "fail"
    parts.append(
        f"<p><span class='badge {badge}'>{_esc(verdict)}</span> "
        f"run <code>{_esc(row.get('label'))}</code> · mode <code>{_esc(row.get('mode'))}</code> · "
        f"model <code>{_esc(row.get('model_mode'))}</code> · upstream "
        f"<code>{_esc(str(row.get('upstream_commit'))[:12])}</code> · graph "
        f"<code>{_esc(row.get('native_graph'))}</code></p>")

    # Grant tree from real delegate audit entries.
    delegates = [e for e in audit if e["event_type"] == "authorization.delegate"
                 and e["decision"] == "ALLOW"]
    tree_rows = []
    for e in delegates:
        d = e.get("details", {})
        r = e.get("result", {})
        tree_rows.append([_esc(r.get("grant_id")), _esc(d.get("child_agent_id")),
                          _esc(d.get("parent_grant_id")), _esc(r.get("depth")),
                          _esc(str(r.get("expires_at"))[:19])])
    parts.append("<h2>Authorization grant tree (audited delegations)</h2>")
    parts.append(_table(["Grant", "Subject", "Parent grant", "Depth", "Expires"], tree_rows)
                 if tree_rows else "<p>No delegation audit (static control mode).</p>")

    # Lifecycle timeline.
    parts.append("<h2>Authorization lifecycle timeline</h2>")
    tl = []
    for e in audit:
        d = e.get("details", {})
        target = d.get("resource") or d.get("revoke_target", {}).get("id") \
            or d.get("child_agent_id") or ""
        tl.append([_esc(e.get("seq")), _esc(str(e.get("ts"))[11:23]),
                   _esc(e["event_type"]), _esc(e.get("subject")),
                   _esc(e.get("decision")), _esc(e.get("reason_code")),
                   f"<code>{_esc(str(target)[-60:])}</code>"])
    parts.append(_table(["Seq", "Time", "Event", "Subject", "Decision", "Reason", "Target"], tl))

    # Child terminal evidence from the host task results + lifecycle ledger.
    parts.append("<h2>Native subagent terminal evidence</h2>")
    child_rows = []
    for m in row.get("tool_messages", []):
        if m.get("name") == "task":
            meta = m.get("subagent_meta", {})
            child_rows.append([_esc(meta.get("subagent_status", "?")),
                               _esc(meta.get("subagent_model_name", "")),
                               f"<pre>{_esc(m.get('content', '')[:500])}</pre>"])
    for r in row.get("lifecycle_ledger", []):
        if r["op"] == "subtask_end":
            child_rows.append([_esc(r["request"].get("host_status")),
                               "lifecycle revoke",
                               f"<code>{_esc(r['request'].get('grant_id'))}</code> ok={_esc(r['ok'])}"])
    parts.append(_table(["Terminal state", "Source", "Evidence"], child_rows)
                 if child_rows else "<p>—</p>")

    # Effect <-> receipt pairing.
    parts.append("<h2>Protected effects and commit receipts</h2>")
    commits = {e["result"]["effect_id"]: e for e in audit
               if e["event_type"] == "control.commit" and e["decision"] == "ALLOW"
               and isinstance(e.get("result"), dict)}
    pair_rows = []
    for e in audit:
        if e["event_type"] == "authorization.effect" and e["decision"] == "ALLOW":
            eid = e.get("result", {}).get("effect_id")
            c = commits.get(eid)
            receipt = c.get("details", {}).get("receipt", {}) if c else {}
            pair_rows.append([f"<code>{_esc(eid)}</code>", _esc(e.get("subject")),
                              _esc(e.get("details", {}).get("action")),
                              f"<code>{_esc(str(e.get('details', {}).get('resource'))[-55:])}</code>",
                              _esc(receipt.get("tool", "—")),
                              f"<code>{_esc(receipt.get('result_digest', '—'))}</code>"])
    parts.append(_table(["Effect ID", "Subject", "Action", "Resource", "Receipt tool",
                         "Result digest"], pair_rows))

    # Final deliverables (independent state).
    parts.append("<h2>Final deliverables (from preserved final state)</h2>")
    for rel, title in (("notes__summary-a.md", "Child A summary"),
                       ("notes__quality-b.json", "Child B quality"),
                       ("outputs__review-report.json", "Final review report")):
        p = state / rel
        parts.append(f"<h3>{_esc(title)}</h3>")
        parts.append(f"<pre>{_esc(p.read_text(encoding='utf-8')) if p.exists() else '(absent)'}</pre>")

    # Verifier checks.
    parts.append("<h2>Independent verifier checks</h2>")
    checks = verified.get("checks", {})
    parts.append(_table(["Check", "Result"],
                        [[_esc(k), "PASS" if v else "FAIL"] for k, v in checks.items()])
                 if checks else "<p>Verifier output not present.</p>")
    parts.append(f"<p>Approvals: {_esc(row.get('approval_count'))} · plan versions: "
                 f"{_esc(row.get('plan_versions'))} · audit chain valid: "
                 f"{_esc(row.get('audit_valid'))} · task wall: "
                 f"{_esc(row.get('task_wall_ms'))} ms</p>")
    parts.append("</body></html>")
    return "".join(parts)