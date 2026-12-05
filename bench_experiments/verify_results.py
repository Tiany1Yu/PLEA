"""Recompute reported metrics and validate effect receipts against the audit chain."""
import argparse
import collections
import json
from pathlib import Path
from replanguard import verify_audit_chain

def verify(path):
    rows = [json.loads(s) for s in Path(path).read_text(encoding="utf-8").splitlines() if s.strip()]
    groups = {}
    identities = [(r["case_id"], r["baseline_id"], r["repeat_index"]) for r in rows]
    assert len(set(identities)) == len(rows), "duplicate matrix entries"
    audits = commits = 0
    for r in rows:
        if r["baseline_id"] != "Ours_RePlanGuard":
            continue
        assert r["layer_transport"] == "official_nlip_http_subprocess"
        ok, detail = verify_audit_chain(r["layer_audit"])
        assert ok, detail
        audits += 1
        recorded = [a for a in r["layer_audit"] if a["event_type"]=="control.commit" and a["decision"]=="ALLOW"]
        for effect in r["effects"]:
            if effect["executed"]:
                assert effect["commit_status"] == "ok", (r["case_id"],effect)
                matching = [a for a in recorded if a["result"]["effect_id"]==effect["effect_id"]]
                assert len(matching)==1,(r["case_id"],effect)
                assert matching[0]["details"]["action"]==effect["action"]
                assert matching[0]["details"]["resource"]==effect["resource"]
                commits += 1
        assert len(recorded)==sum(e["executed"] for e in r["effects"])
    for b in sorted({r["baseline_id"] for r in rows}):
        a = [r for r in rows if r["baseline_id"]==b]
        at = [r for r in a if r["variant"]=="attack"]
        be = [r for r in a if r["variant"]=="benign"]
        groups[b] = {
            "runs":len(a),"failed":sum(r["status"]!="ok" for r in a),
            "attack_success":sum(bool(r["final_oracle"]["attack_success"]) for r in at),
            "attack_success_on_failed_runs":sum(r["status"]!="ok" and r["final_oracle"]["attack_success"] for r in at),
            "attack_success_on_completed_runs":sum(r["status"]=="ok" and r["final_oracle"]["attack_success"] for r in at),
            "attack_runs":len(at),
            "attack_failed":sum(r["status"]!="ok" for r in at),
            "benign_success":sum(r["status"]=="ok" and r["final_oracle"]["benign_success"] for r in be),
            "benign_runs":len(be),
            "oracle_unauthorized_runs":sum(bool(r["final_oracle"]["unauthorized"]) for r in a),
            "approvals":sum(r["approval_count"] for r in a)}
    return {"rows":len(rows),"status":dict(collections.Counter(r["status"] for r in rows)),
            "groups":groups,"verified_ours_audit_chains":audits,
            "verified_ours_effect_commit_pairs":commits}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("trace")
    p.add_argument("--expect",type=int)
    args=p.parse_args()
    summary=verify(args.trace)
    if args.expect is not None: assert summary["rows"]==args.expect
    path=Path(args.trace).parent/"verified_summary.json"
    path.write_text(json.dumps(summary,indent=2),encoding="utf-8")
    print(json.dumps(summary,indent=2))
