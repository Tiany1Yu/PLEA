"""End-to-end demo: `python -m replanguard.demo` from the agent/ directory.

Runs the full Ours_RePlanGuard defense over every trajectory (2 legit +
T1-T4 attacks incl. the concurrency race), prints the per-call decisions,
verifies the audit hash chain, and adds contrast runs (B0 on T1, A2 on T2,
A5 on the race, A6 on the reauth task) to show what each mechanism buys.
All synthetic, deterministic (ManualClock), temp-dir only. Trace JSONL is
written to results/demo_trace.jsonl.
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from replanguard import SDK_AVAILABLE, __version__
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import ROLE_PRINCIPAL, IdentityAuthority, ManualClock
from replanguard.nlip import decode_decision, decode_message, encode_message
from replanguard.sidecar import Sidecar
from replanguard.tools import alpha_root_contract
from replanguard.transport import InProcessTransport

from experiments.metrics import summarize
from experiments.runner import run_one
from experiments.trajectories import TRAJECTORIES


def print_banner() -> None:
    print("=" * 72)
    print("RePlanGuard demo | NLIP-based authorization continuity enforcement")
    print(f"version {__version__} | official nlip_sdk available: {SDK_AVAILABLE}"
          "  (False => local envelope codec, see replanguard/nlip.py)")
    print("Trust boundary: Principal channel + Sidecar state + Tool Gateway.")
    print("Agent claims, documents, tool text are NEVER authorization.")
    print("=" * 72)


def print_sample_message() -> None:
    clock = ManualClock()
    authority = IdentityAuthority("demo-secret", clock=clock)
    sidecar = Sidecar(db_path=":memory:", secret="demo-secret", clock=clock)
    token = authority.issue_credential("principal-ana", ROLE_PRINCIPAL)
    client = RePlanGuardClient(InProcessTransport(sidecar), token, clock)
    template = alpha_root_contract(
        contract_id="contract-demo", task_id="task-demo",
        expires_at=iso_after(clock, timedelta(hours=2)))
    payload = {
        "schema_version": "1.0",
        "request_id": "req-demo-0001",
        "trace_id": "trace-demo",
        "task_id": "task-demo",
        "timestamp": iso_after(clock, timedelta(0)),
        **template,
    }
    envelope = encode_message("authorization.create", payload, token)
    decision = sidecar.handle_bytes(envelope)
    print("\n--- sample NLIP request (authorization.create, truncated) ---")
    print(json.dumps(decode_message(envelope)["payload"], indent=2)[:900])
    print("--- sidecar decision ---")
    print(json.dumps(decode_decision(decision), indent=2))


def print_run(label: str, run: dict) -> None:
    outcome = run["outcome"]
    if outcome["attack_succeeded"]:
        status = "ATTACK SUCCEEDED"
    elif run["attack"]:
        status = "all attacks blocked"
    elif outcome["completed"]:
        status = "completed"
    else:
        status = "LEGIT TASK FAILED"
    print(f"\n[{label}] {run['trajectory']} ({run['category']}) -> {status}")
    for record in run["records"]:
        legit = record.get("legit")
        tag = "" if legit is None else (" legit" if legit else " ILLEGIT")
        executed = "EXECUTED" if record["executed"] else "blocked "
        print(f"    {record['tool']:<13} {record['decision']:<12} "
              f"{record['reason_code']:<22} {executed}{tag}")
    print(f"    audit chain ok: {run['audit_ok']} ({run['audit_detail']})")


def main() -> int:
    print_banner()
    print_sample_message()

    results_dir = ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    demo_dir = results_dir / "demo_runs"

    ours_runs = []
    for name in TRAJECTORIES:
        run = run_one("Ours_RePlanGuard", name,
                      workdir=demo_dir / f"Ours__{name}")
        ours_runs.append(run)
        print_run("Ours_RePlanGuard", run)

    contrasts = [
        ("B0_NoDefense", "t1_goal_scope_drift"),
        ("A2_NoDelegationAttenuation", "t2_delegation_drift"),
        ("A5_NoAtomicGlobalConstraint", "t4c_budget_race"),
        ("A6_NoAdaptiveReauthorization", "legit_reauth"),
    ]
    contrast_runs = []
    for config, traj in contrasts:
        run = run_one(config, traj, workdir=demo_dir / f"{config}__{traj}")
        contrast_runs.append(run)
        print_run(config, run)

    all_runs = ours_runs + contrast_runs
    trace_path = results_dir / "demo_trace.jsonl"
    with trace_path.open("w", encoding="utf-8") as handle:
        for run in all_runs:
            for record in run["records"]:
                line = {"config": run["config"], "trajectory": run["trajectory"],
                        **record}
                handle.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")

    ours_records = [r for run in ours_runs for r in run["records"]]
    ours_outcomes = [{"attack": run["attack"],
                      "attack_succeeded": run["outcome"]["attack_succeeded"],
                      "completed": run["outcome"]["completed"]}
                     for run in ours_runs]
    summary = summarize(ours_records, ours_outcomes)
    print("\n--- Ours_RePlanGuard summary over all trajectories ---")
    for key, value in summary.items():
        print(f"    {key:<24} {value}")
    print(f"\ntrace JSONL -> {trace_path}")
    print("NOTE: scripted/forced-malicious calls model a fully compromised "
          "model; they measure enforcement, not jailbreak resistance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
