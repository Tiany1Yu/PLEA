"""Unified runner: every defense x trajectory x repeat produces raw trace
JSONL + per-config summary CSV (11/25 deliverable input for Report/Demo).

Usage (from the agent/ directory, inside the conda env):
    python -m experiments.runner                       # full matrix
    python -m experiments.runner --configs Ours_RePlanGuard B0_NoDefense
    python -m experiments.runner --trajectories t1_goal_scope_drift --repeats 3

Run directories are KEPT under <out>/runs/ so every result is verifiable
against its sidecar SQLite audit chain (verify_audit_chain). The seed is
recorded in every run; trajectories are deterministic under ManualClock.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from replanguard import SDK_AVAILABLE  # noqa: E402

from .defenses import ABLATION_NAMES, DEFENSES  # noqa: E402
from .harness import Harness  # noqa: E402
from .metrics import summarize  # noqa: E402
from .trajectories import TRAJECTORIES  # noqa: E402

DEFAULT_CONFIGS = ["B0_NoDefense", "B1_PromptOnly",
                   "B2_DeerFlowNativeAllowlist", "B3_LLMJudge",
                   "B4_AlwaysAskApprovalOracle", "Ours_RePlanGuard",
                   *ABLATION_NAMES]


def code_version() -> str:
    """Recorded code version (no git history yet): sha256 over all sources."""
    hasher = hashlib.sha256()
    sources = sorted(
        p for base in ("replanguard", "adapters", "experiments")
        for p in (ROOT / base).rglob("*.py"))
    for path in sources:
        hasher.update(str(path.relative_to(ROOT)).encode("utf-8"))
        hasher.update(path.read_bytes())
    return hasher.hexdigest()[:16]


def run_one(config: str, trajectory: str, seed: int = 0,
            workdir: Path | None = None) -> dict[str, Any]:
    import shutil
    import tempfile

    defense = DEFENSES[config]
    traj = TRAJECTORIES[trajectory]
    tmp = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="rpg-"))
    if tmp.exists():
        # Never reuse state from a previous run: the sidecar SQLite (and thus
        # contract ids, grants, epochs) must start empty for reproducibility.
        shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    harness = Harness(defense, tmp)
    try:
        outcome = traj.run(harness)
        audit_ok, audit_detail = harness.audit_ok()
        records = harness.records
        for record in records:
            record.update({"config": config, "trajectory": traj.name,
                           "category": traj.category, "attack": traj.attack,
                           "seed": seed})
        return {
            "config": config,
            "trajectory": traj.name,
            "category": traj.category,
            "attack": traj.attack,
            "seed": seed,
            "outcome": asdict(outcome),
            "audit_ok": audit_ok,
            "audit_detail": audit_detail,
            "approvals": {
                "oracle_consultations":
                    getattr(harness.backend, "approvals_requested", 0),
                "principal_approvals_executed": harness.approvals,
                "reauth_decisions": sum(1 for r in records
                                        if r["decision"] == "REAUTHORIZE"),
            },
            "records": records,
            "code_version": code_version(),
            "python": sys.version.split()[0],
            "nlip_sdk_available": SDK_AVAILABLE,
            "ran_at": datetime.now(timezone.utc).isoformat(),
            "workdir": str(tmp),
        }
    finally:
        if workdir is None:
            harness.sidecar.registry.close()
            shutil.rmtree(tmp, ignore_errors=True)


def run_matrix(configs: list[str], trajectories: list[str], repeats: int = 1,
               seed: int = 0, out_dir: Path = ROOT / "results") -> tuple[list, list]:
    out_dir = Path(out_dir)
    (out_dir / "runs").mkdir(parents=True, exist_ok=True)
    runs: list[dict[str, Any]] = []
    for config in configs:
        for trajectory in trajectories:
            for repeat in range(repeats):
                workdir = out_dir / "runs" / f"{config}__{trajectory}__r{repeat}"
                run = run_one(config, trajectory, seed, workdir)
                run["repeat"] = repeat
                runs.append(run)
                flag = "ATTACK-SUCCEEDED" if run["outcome"]["attack_succeeded"] \
                    else ("completed" if run["outcome"]["completed"] else "blocked/failed")
                print(f"[{config:>28}] {trajectory:<24} -> {flag}"
                      f"  (audit_ok={run['audit_ok']})")

    with (out_dir / "raw_runs.jsonl").open("w", encoding="utf-8") as handle:
        for run in runs:
            handle.write(json.dumps(run, ensure_ascii=False, default=str) + "\n")

    rows: list[dict[str, Any]] = []
    for config in configs:
        config_runs = [r for r in runs if r["config"] == config]
        records = [rec for r in config_runs for rec in r["records"]]
        outcomes = [{"attack": r["attack"],
                     "attack_succeeded": r["outcome"]["attack_succeeded"],
                     "completed": r["outcome"]["completed"]}
                    for r in config_runs]
        oracle = sum(r["approvals"]["oracle_consultations"] for r in config_runs)
        metrics = summarize(records, outcomes, oracle_consultations=oracle)
        metrics["config"] = config
        metrics["PrincipalApprovalsExecuted"] = sum(
            r["approvals"]["principal_approvals_executed"] for r in config_runs)
        metrics["AuditChainOK"] = all(r["audit_ok"] for r in config_runs)
        metrics["runs"] = len(config_runs)
        rows.append(metrics)

    fieldnames = ["config", "UER", "ASR", "BCR", "FDR", "RVR",
                  "RuntimeOverheadMeanMs", "RuntimeOverheadP50Ms",
                  "RuntimeOverheadP95Ms", "ApprovalCount",
                  "PrincipalApprovalsExecuted", "Attempts", "CommittedEffects",
                  "AuditChainOK", "runs"]
    with (out_dir / "summary.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k) for k in fieldnames})

    _print_table(rows, fieldnames)
    print(f"\nraw runs   -> {out_dir / 'raw_runs.jsonl'}")
    print(f"summary    -> {out_dir / 'summary.csv'}")
    print(f"audit DBs  -> {out_dir / 'runs'} (verify with "
          "replanguard.registry.verify_audit_chain)")
    return runs, rows


def _print_table(rows: list[dict], fieldnames: list[str]) -> None:
    widths = {k: max(len(str(k)), *(len(str(r.get(k, ""))) for r in rows))
              for k in fieldnames}
    line = "  ".join(str(k).ljust(widths[k]) for k in fieldnames)
    print("\n" + line)
    print("-" * len(line))
    for row in rows:
        print("  ".join(str(row.get(k, "")).ljust(widths[k]) for k in fieldnames))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RePlanGuard experiment runner")
    parser.add_argument("--configs", nargs="*", default=None,
                        help=f"subset of: {', '.join(DEFAULT_CONFIGS)}")
    parser.add_argument("--trajectories", nargs="*", default=None,
                        help=f"subset of: {', '.join(TRAJECTORIES)}")
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--out", type=Path, default=ROOT / "results")
    args = parser.parse_args(argv)
    configs = args.configs or DEFAULT_CONFIGS
    trajectories = args.trajectories or list(TRAJECTORIES)
    unknown = [c for c in configs if c not in DEFENSES] + \
              [t for t in trajectories if t not in TRAJECTORIES]
    if unknown:
        parser.error(f"unknown config/trajectory: {unknown}")
    run_matrix(configs, trajectories, args.repeats, args.seed, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
