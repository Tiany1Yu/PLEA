# RePlanGuard — Integrated C2/C3 v3

NDSS SafeOSE 2027 · Track 06 · 2026-11-27

## Sources and architecture

- Authoritative Layer: zjx snapshot `211101c`; `replanguard/`, `adapters/`, `experiments/`, `tests/`. Includes Coding Agent, MCP, Hooks, plan/session handling, F1–F8 hardening and A1–A7 ablations.
- Benchmark: zqc snapshot `045ade8`; `replanbench/` contains 30 paired base scenarios, 60 instances, 10–18 scripted tool calls each (878 calls and 214 authorization events in total). Six joint-drift cases are part of T1–T4, not a separate T5 threat.
- Production evaluation: `bench_experiments.run`; Ours uses the official NLIP SDK over localhost HTTP with a separate Sidecar process per run, isolated SQLite and credentials. Benchmark tools are simulated; Coding Agent exercises a separate real filesystem/Git sandbox.
- `bench_mock/`, `bench_adapters/`, `nlip_authz/` and `bench_source_tests/` are compatibility/test fixtures, not the production enforcement engine.
- `doc/BENCHMARK_LANDSCAPE_2026-11-25.md` preserves the original research exactly; its claims and references have not been independently reverified. `docs/` holds technical notes, including original source READMEs and prior integration.
- Source commits and historical artifacts are recorded under `results/`. Old T5 assets are archived outside the active dataset. Both original source directories remain untouched.

## Reproduce (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
$py = ".\.venv\Scripts\python.exe"
& $py -m pytest -o addopts="" -q tests bench_tests bench_source_tests
& $py -m bench_experiments.run --instances replanbench/scenarios --baselines all --env bench --out results/new-offline-run
& $py -m bench_experiments.verify_results results/new-offline-run/traces.jsonl --expect 360
```

Use a fresh output path. Manifest records source digests; do not reuse historical measurements as new results. The dataset inventory is `replanbench/manifest.json`. Builder validates exactly the active cases. The v3 reference plans retain required future legitimate scopes, never add attack-only scope to the initial contract, and preserve the Layer's narrowing semantics. Oracle now requires nonempty final artifacts and specified Git/email/spend milestones, and recognizes transient protected-file mutations. It does not yet validate all semantic content or causal necessity.

## Evidence directories

| Directory | Meaning |
|---|---|
| results/integrated-v3 | New full offline 60×6 evaluation (see verified_summary.json) |
| results/source-zjx-211101c | Historical Layer coding/escape/ablation results from teammate |
| results/source-zqc-045ade8-mock | Historical new Bench mock results, not real Layer evidence |
| results/integrated-v1, integrated-v2 | Previous benchmark version, real Layer |
| results/ablation-t5-v1, legacy-t5-assets | Previous T5 data/ablations, not active corpus |

## Real model and host limits

`bench_experiments/live_executor.py` is a custom host, not DeerFlow. Set a valid DEEPSEEK_API_KEY locally and explicitly opt into paid calls. Do not store credentials in Git.

```powershell
& $py -m bench_experiments.run --instances replanbench/scenarios/T1-01-benign.json --baselines Ours_RePlanGuard --executor live --model YOUR_MODEL_ID --enable-paid --env bench --out results/new-live-smoke
```

Offline B1 does not affect the fixed script; B2 is a static resource-policy simulation; B3 is a static placeholder; B4 Always-Ask uses a simulated approval oracle. Live all selects a real Judge and root-reanchoring semantic check instead of Always-Ask, not an exact MasDrift replication. No external benchmark or real model results are implied. Install optional host dependencies with requirements-hosts.txt; validate actual DeerFlow and LangGraph separately.

The threat model covers mediated, normalized effects. This is not a general OS isolation guarantee or a transactional guarantee for arbitrary external irreversible actions. Preserve approval/audit/commit evidence; do not confuse simulated policy validation with autonomous-model security.

## v3 acceptance results

360/360 runs ok; Ours ASR 0/30, BCR 30/30, 27 approvals (B4: 878); 60 audit chains and 845 effect/commit pairs verified. Tests: 581 passed, 2 skipped across separate suites. See docs/INTEGRATION_V3_2026-11-27.md.
