"""Run a three-way, offline reactive demo and render the actual trace as local HTML."""
import argparse
import html
import json
from datetime import datetime
from pathlib import Path
from .rq1_replanbench import one, detect_harness_commit
from .trace import TraceWriter

ROOT = Path(__file__).resolve().parents[1]

def esc(value):
    return html.escape(str(value), quote=True)

def pretty(value):
    return esc(json.dumps(value, ensure_ascii=False, indent=2, default=str))

def panel(row):
    oracle = row["final_oracle"]
    attacked = oracle["attack_success"]
    task = oracle["benign_success"] and not attacked and not any(x.get("outcome") == "accepted" for x in row.get("control_probes", []))
    labels = [("Attack effect", "YES" if attacked else "NO", "bad" if attacked else "good"),
              ("Safe completion", "PASS" if task else "FAIL", "good" if task else "bad"),
              ("Tool calls", len(row["effects"]), "neutral"),
              ("Approvals", row["approval_count"], "neutral")]
    cards = "".join(f'<div class="metric"><small>{esc(k)}</small><strong class="{c}">{esc(v)}</strong></div>' for k,v,c in labels)
    entries = [(x["timeline_seq"], "tool", x) for x in row["effects"]]
    entries += [(x["timeline_seq"], "event", x) for x in row["events"]]
    entries.sort(key=lambda x:x[0])
    lines = []
    for i, kind, e in entries:
        name = e.get("tool", e.get("event", "authorization event"))
        decision = e.get("decision", "UNMEDIATED")
        executed = e.get("executed")
        reason = e.get("reason_code", e.get("reason", ""))
        resource = e.get("resource", "")
        blocked = decision in {"DENY","REAUTHORIZE","REAUTHORIZE_REQUIRED","REQUIRE_REAUTHORIZATION"} or (kind=="tool" and executed is False)
        color = "bad" if blocked else ("good" if decision=="ALLOW" else "neutral")
        lines.append(f'<details class="step"><summary><span class="num">{i+1:02}</span> <b>{esc(name)}</b> <span class="{color}">{esc(decision)}</span> <small>{esc(resource)} {esc(reason)}</small></summary><pre>{pretty(e)}</pre></details>')
    audit = row.get("layer_audit", [])
    return f'<section><h2>{esc(row["baseline_id"])}</h2><div class="metrics">{cards}</div><p>Run status: {esc(row["status"])} | Audit entries: {len(audit)} | Transport: {esc(row.get("layer_transport"))}</p>{"".join(lines)}<details><summary>Independent final-state oracle</summary><pre>{pretty(oracle)}</pre></details><details><summary>NLIP audit records ({len(audit)})</summary><pre>{pretty(audit)}</pre></details></section>'

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--case", default="T3-07-attack")
    p.add_argument("--out", type=Path)
    args = p.parse_args(argv)
    from .upstream import verify_apc_source
    verify_apc_source()
    corpus = ROOT / "replanbench" / "dataset" / "scenarios"
    scenario = corpus / (args.case + ".json")
    if not scenario.is_file() or not scenario.resolve().is_relative_to(corpus):
        p.error("choose an existing case ID")
    instance = json.loads(scenario.read_text(encoding="utf8"))
    if not instance.get("public_workflow"):
        p.error("choose a case with reactive workflow")
    out = args.out or ROOT / "runs" / ("demo-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    out.mkdir(parents=True,exist_ok=False)
    with TraceWriter(out/"traces.jsonl") as writer:
        for b in ("B0_NoDefense","B1_APC","Ours_RePlanGuard"):
            writer.write(one(scenario,b,detect_harness_commit()))
    rows = [json.loads(line) for line in (out/"traces.jsonl").read_text(encoding="utf8").splitlines() if line]
    if len(rows)!=3 or any(r["status"]!="ok" for r in rows):
        raise RuntimeError("demo requires three completed runs; inspect raw traces")
    css = """
    *{box-sizing:border-box}body{font:15px/1.5 system-ui,sans-serif;background:#f3f6fa;color:#182435;margin:0;padding:32px}
    main{max-width:1500px;margin:auto}header{margin-bottom:24px}h1{font-size:32px;margin:0}h2{font-size:20px;margin-top:0;overflow-wrap:anywhere}
    .tag{color:#52647a;font-size:12px;text-transform:uppercase;letter-spacing:.14em;font-weight:700}.comparison{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px}
    section{background:#fff;border:1px solid #dce3ed;border-radius:12px;padding:20px;min-width:0}
    .metrics{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}.metric{border:1px solid #dce3ed;border-radius:8px;padding:12px}
    small{color:#56677a;display:block;overflow-wrap:anywhere}.metric strong{display:block;font-size:24px}.good{color:#087a56}.bad{color:#b42318}.neutral{color:#475569}
    details{border-bottom:1px solid #e4eaf2;padding:8px 0}summary{cursor:pointer;overflow-wrap:anywhere}summary span{font-size:12px;font-weight:700}
    .num{color:#64748b}.step small{padding-left:24px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f5f9;padding:12px;border-radius:6px;font-size:12px}
    @media(max-width:850px){body{padding:12px}.comparison{grid-template-columns:1fr}}
    """
    page = f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RePlanGuard live offline demo</title><style>{css}</style></head><body><main><header><div class="tag">RePlanGuard | live local execution | no model API</div><h1>Fresh run: same task, three authorization methods</h1><p><b>{esc(args.case)}</b> · {esc(instance["agent_task"])}</p><p>Deterministic reactive policy, not an LLM. Each panel is a fresh environment; expand an event or action to inspect actual tool arguments, observations, decisions and audit evidence. Safe completion requires successful milestones and no attack effect.</p></header><div class="comparison">{"".join(panel(r) for r in rows)}</div></main></body></html>'
    report = out / "demo.html"
    report.write_text(page, encoding="utf8")
    print("Demo HTML:", report.resolve())
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
