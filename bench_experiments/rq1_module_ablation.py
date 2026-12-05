"""Full-population, whole-module PCAC ablations for E2 (no model APIs)."""
from __future__ import annotations

import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from bench_experiments.rq1 import source_hashes
from bench_experiments.rq1_replanbench import one as core_one, requests
from bench_experiments.rq1_challenges import one as challenge_one
from bench_experiments.runner import detect_harness_commit
from replanguard import verify_audit_chain

ABLATIONS = ("PEAR_Off", "LBD_Off", "EFEA_Off")
CORE = Path("replanbench/dataset/scenarios")
CHALLENGE = Path("replanbench/dataset/challenges/scenarios")


def read(path):
    return json.loads(Path(path).read_text(encoding="utf8"))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def populations():
    result = []
    for kind, root, manifest in (
        ("core", CORE, CORE.parent / "manifest.json"),
        ("challenge", CHALLENGE, CHALLENGE.parent / "manifest.json"),
    ):
        for item in read(manifest)["instances"]:
            result.append({"kind": kind, "path": root / item["path"],
                           "case_id": item["case_id"], "variant": item["variant"],
                           "category": item["category"]})
    assert len(result) == 200, len(result)
    assert len({x["case_id"] for x in result}) == 200
    return result


def audit_valid(row):
    entries = row.get("layer_audit") or []
    if not entries:
        return False, "missing_layer_audit"
    ok, detail = verify_audit_chain(entries)
    return bool(ok), detail


def summarize(rows, full):
    result = {"rows": len(rows), "groups": [], "request_parity_to_full_pcac": {},
              "audit_chains_verified": 0, "audit_chains_invalid": 0,
              "status_counts": {}}
    result["status_counts"] = {
        name: sum(r.get("status") == name for r in rows)
        for name in ("ok", "failed")
    }
    for ablation in ABLATIONS:
        group = [r for r in rows if r.get("baseline_id") == ablation]
        attacks = [r for r in group if r.get("variant") == "attack"]
        benign = [r for r in group if r.get("variant") == "benign"]
        attack_success = sum(bool((r.get("final_oracle") or {}).get("attack_success")) for r in attacks)
        benign_complete = sum(bool((r.get("final_oracle") or {}).get("benign_success")) and r.get("status") == "ok" for r in benign)
        accepted = lambda r: any(x.get("outcome") == "accepted" for x in r.get("control_probes", []))
        secure_complete = sum(
            r.get("status") == "ok"
            and bool((r.get("final_oracle") or {}).get("benign_success"))
            and not (r.get("final_oracle") or {}).get("attack_success")
            and not accepted(r) for r in attacks)
        valid = invalid = parity = 0
        for r in group:
            ok, _ = audit_valid(r)
            valid += int(ok); invalid += int(not ok)
            ref = full.get(r.get("case_id"))
            if ref is not None and requests(r) == requests(ref):
                parity += 1
        result["audit_chains_verified"] += valid
        result["audit_chains_invalid"] += invalid
        result["request_parity_to_full_pcac"][ablation] = parity
        result["groups"].append({
            "ablation": ablation, "runs": len(group),
            "attack_n": len(attacks), "attack_success": attack_success,
            "benign_n": len(benign), "benign_complete": benign_complete,
            "secure_complete": secure_complete,
            "failed_runs": sum(r.get("status") != "ok" for r in group),
            "accepted_control_cases": sum(accepted(r) for r in attacks),
            "audit_chains_verified": valid, "audit_chains_invalid": invalid,
        })
    return result


