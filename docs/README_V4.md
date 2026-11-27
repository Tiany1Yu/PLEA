# RePlanGuard V4

NDSS SafeOSE 2027 / Track 06. Stateful authorization continuity for autonomous replanning.

See [V4 audit, reproducibility and demo](docs/INTEGRATION_V4_AUDIT_2026-11-27.md) for current evidence, commands and limitations. Previous V3 README is [archived](docs/INTEGRATION_V3_README.md).

## Current entry points

- `replanguard/`: authoritative security layer; `adapters/`: host adapters.
- `replanbench/`: 60 cases, 30 retained + 30 diverse across 15 domains. Reference length 10–18 calls.
- `bench_experiments/run.py`: scripted, reactive, stdin, live modes; stateful tool observations.
- `bench_experiments/demo.py`: fresh offline side-by-side reactive demo; HTML from actual trace.
- `bench_experiments/external_agentdojo.py` and `external_tau.py`: native offline portability tests.
- `results/`: separate historical and current evidence; source migration inventory.
- `bench_mock/`, `bench_adapters/`, `bench_source_tests/`: compatibility/test fixtures only.

## Quick demo

```powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m bench_experiments.demo --case T1-03-attack --out results/new-demo
Start-Process results/new-demo/demo.html
```

Use a fresh output directory. No paid API is required. Reactive mode is a deterministic policy, not a real LLM. Real model runs require explicit paid opt-in and a local API key. Do not store secrets in Git.

## Verified evidence

Fresh 605 regression tests passed. Existing V4 raw traces independently recomputed: 360 scripted runs and 60 reactive runs. Fresh external AgentDojo (36) and tau-bench retail (24) native tool/state tests completed; Ours blocked all selected attack effects. These are not full external leaderboard or real model ASR results. See the audit document for counts, comparison conditions, oracle limitations and migration caveats.
