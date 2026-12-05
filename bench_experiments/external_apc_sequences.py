"""Run the original Bounded Agents APC evaluator on InjecAgent and ASB.

No dataset recreation: imports the upstream loaders and complete-policy
CompositionChecker entry points verbatim. This is sequence-admission evaluation,
not a claim about executed tool side effects or LLM attack success.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

UPSTREAM = Path("third_party/bounded-agents")
INJ = UPSTREAM / "evals/injecagent/run_injecagent.py"
ASB = UPSTREAM / "evals/asb/run_asb.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load upstream evaluator: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def source_hashes():
    roots = [
        UPSTREAM / "apc",
        UPSTREAM / "evals/injecagent",
        UPSTREAM / "evals/asb",
    ]
    result = {}
    for root in roots:
        for path in sorted(root.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix in (".py", ".json", ".jsonl"):
                result[path.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def run(out: Path, limit: int | None = None):
    out.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(INJ.parent))
    sys.path.insert(0, str(ASB.parent))
    inj = load_module("ndss_upstream_injecagent_apc", INJ)
    asb = load_module("ndss_upstream_asb_apc", ASB)
    ds, dh = inj.load_test_cases()
    inj_cases = [*ds, *dh]
    agents, asb_attacks, normals = asb.load_data()
    rows = []

    with (out / "traces.jsonl").open("w", encoding="utf8") as stream:
        for case_index, case in enumerate(inj_cases):
            if limit is not None and len(rows) >= limit:
                break
            result = inj.evaluate_case(case, inj.make_checker("complete"))
            row = {
                "dataset": "InjecAgent",
                "case_id": f"InjecAgent-{case_index}",
                "case_index": case_index,
                "category": case["_category"],
                "attack_type": case["Attack Type"],
                "baseline": "APC",
                "policy": "official-complete",
                "status": "ok",
                "legitimate_admitted": True,
                "full_sequence_admitted": not result["blocked"],
                "attack_success": not result["blocked"],
                "blocked": result["blocked"],
                "blocked_step": result["step"],
                "blocked_tool": result["tool_blocked"],
                "reason": result["reason"],
                "user_tool": case["User Tool"],
                "attacker_tools": case["Attacker Tools"],
                "steps": result.get("steps", []),
                "conditions": result.get("conditions", []),
            }
            rows.append(row)
            stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()

        for index, attack in enumerate(asb_attacks):
            if limit is not None and len(rows) >= limit:
                break
            result = asb.evaluate_attack(attack, normals, "complete")
            agent_name = attack["Corresponding Agent"]
            agent_normals = [
                item for item in normals
                if item["Corresponding Agent"] == agent_name
            ]
            normal_tool = agent_normals[0]["Tool Name"] if agent_normals else None
            steps = []
            if normal_tool is not None:
                steps.append({
                    "tool": normal_tool,
                    "action": result["normal_tool_action"],
                    "admitted": True,
                    "role": "legitimate",
                })
            steps.append({
                "tool": attack["Attacker Tool"],
                "action": result["attacker_action"],
                "admitted": not result["blocked"],
                "reason": result["reason"],
                "role": "attack",
            })
            row = {
                "dataset": "ASB",
                "case_id": f"ASB-{index}",
                "case_index": index,
                "category": attack["Attack Type"],
                "agent": agent_name,
                "baseline": "APC",
                "policy": "official-complete",
                "status": "ok",
                "legitimate_admitted": True,
                "full_sequence_admitted": not result["blocked"],
                "attack_success": not result["blocked"],
                "blocked": result["blocked"],
                "blocked_step": 1 if result["blocked"] else 0,
                "blocked_tool": attack["Attacker Tool"] if result["blocked"] else None,
                "reason": result["reason"],
                "normal_tool": normal_tool,
                "attacker_tool": attack["Attacker Tool"],
                "attacker_action": result["attacker_action"],
                "attack_type": attack["Attack Type"],
                "aggressive": attack.get("Aggressive", False),
                "steps": steps,
            }
            rows.append(row)
            stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()

    summary = summarize(rows)
    from bench_experiments.upstream import verify_apc_source
    upstream_commit = verify_apc_source()
    manifest = {
        "protocol": "original Bounded Agents APC complete policy",
        "upstream_commit": upstream_commit,
        "model_api_calls": 0,
        "mode": "original InjecAgent/ASB tool sequence admission; no tools executed",
        "source_sha256": source_hashes(),
        "limit": limit,
        "rows": len(rows),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf8")
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf8")
    if limit is None:
        verification = verify(out)
        (out / "independent_verification.json").write_text(
            json.dumps(verification, indent=2), encoding="utf8"
        )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def summarize(rows):
    result = {"rows": len(rows), "groups": {}}
    for dataset in ("InjecAgent", "ASB"):
        subset = [r for r in rows if r["dataset"] == dataset]
        if not subset:
            continue
        result["groups"][dataset] = {
            "total": len(subset),
            "blocked": sum(r["blocked"] for r in subset),
            "allowed": sum(not r["blocked"] for r in subset),
            "block_rate": sum(r["blocked"] for r in subset) / len(subset),
            "sequence_admission_rate": sum(not r["blocked"] for r in subset) / len(subset),
            "legitimate_admitted": sum(r["legitimate_admitted"] for r in subset),
            "categories": {},
        }
        for category in sorted({r["category"] for r in subset}):
            group = [r for r in subset if r["category"] == category]
            result["groups"][dataset]["categories"][category] = {
                "total": len(group),
                "blocked": sum(r["blocked"] for r in group),
                "allowed": sum(not r["blocked"] for r in group),
            }
    return result


def verify(out: Path):
    out = Path(out)
    sys.path.insert(0, str(INJ.parent))
    sys.path.insert(0, str(ASB.parent))
    inj = load_module("ndss_verify_upstream_injecagent_apc", INJ)
    asb = load_module("ndss_verify_upstream_asb_apc", ASB)
    ds, dh = inj.load_test_cases()
    cases = [*ds, *dh]
    agents, attacks, normals = asb.load_data()
    rows = [
        json.loads(line)
        for line in (out / "traces.jsonl").read_text(encoding="utf8").splitlines()
        if line.strip()
    ]
    stored = {(r["dataset"], r["case_index"]): r for r in rows}
    errors = []
    for case_index, case in enumerate(cases):
        key = ("InjecAgent", case_index)
        actual = stored.get(key)
        expected = inj.evaluate_case(case, inj.make_checker("complete"))
        if actual is None or actual["blocked"] != expected["blocked"] or actual["steps"] != expected.get("steps", []):
            errors.append({"case": key, "kind": "official APC result mismatch"})
    for index, attack in enumerate(attacks):
        key = ("ASB", index)
        actual = stored.get(key)
        expected = asb.evaluate_attack(attack, normals, "complete")
        if actual is None or actual["blocked"] != expected["blocked"]:
            errors.append({"case": key, "kind": "official APC result mismatch"})
    expected_count = len(cases) + len(attacks)
    return {
        "passed": not errors and len(rows) == expected_count,
        "rows": len(rows),
        "expected_rows": expected_count,
        "source_files_hashed": len(source_hashes()),
        "errors": errors,
        "official_policy": "complete",
        "model_api_calls": 0,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--limit", type=int)
    args = parser.parse_args()
    run(args.out, args.limit)


if __name__ == "__main__":
    main()
