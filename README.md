# RePlanGuard V5

NDSS SafeOSE 2027 / Area 06. Stateful authorization continuity for autonomous replanning.

**Reviewer quickstart:** Python 3.13, source checkout, no paid API.

```sh
python -m venv .venv
# Activate .venv (Windows: .venv\Scripts\Activate.ps1; Unix: source .venv/bin/activate)
python -m pip install -r requirements-lock.txt
python -m bench_experiments.reviewer_demo
```

Open http://127.0.0.1:8765 on the same machine and choose T1–T4. Each click executes a fresh No Defense / RePlanGuard pair with real stateful sandbox effects and authoritative NLIP HTTP layer. The executor is a deterministic reactive policy, not an LLM. Approval is simulated by a trusted oracle.

CLI fallback:

```sh
python -m bench_experiments.demo --dataset v5 --case T3-07-attack --out results/demo-fresh
```

Open results/demo-fresh/demo.html. Use a fresh output path.

## Benchmark and reproduction

```sh
python -m replanbench.scenarios.build_v5
python -m bench_experiments.run --instances replanbench/v5/scenarios --env bench --executor reactive --baselines B0_NoDefense,Ours_RePlanGuard --out results/reactive-v5-fresh
python -m bench_experiments.verify_results results/reactive-v5-fresh/traces.jsonl --expect 120
python -m pytest -o addopts= -q tests bench_tests bench_source_tests
```

V5: 60 instances, 30 domains, six topologies, 10–30 reference tool calls. Fresh 120/120 reactive runs completed; B0 attack 30/30, Ours 0/30, both benign 30/30; 60 audit chains and 1060 effect/commit pairs verified. V4 stays in replanbench/scenarios. V4 baseline and selected external native-tool experiments are separately documented.

## Project map

- replanguard/ — authoritative layer and NLIP interfaces
- adapters/ — host adapters
- replanbench/v5/ — versioned benchmark
- bench_experiments/ — scripted/reactive/stdin/live executors, independent verification, external adapters, demo
- results/reactive-v5/ — raw traces, manifest, verified summary
- docs/SUBMISSION_READINESS_2026-11-27.md — reviewer storyboard, release checklist, evidence limitations
- docs/INTEGRATION_V4_AUDIT_2026-11-27.md — previous evidence and reproduction

No model API is needed for offline experiments. Paid-model evaluation is separate. No claim of real-model ASR is made by the reactive matrix. Team license and clean checkout/public release remain pending.

## Full offline evaluation and native DeerFlow

See [full evaluation report](docs/OFFLINE_EVALUATION_2026-11-27.md) for the 360-run V5 matrix, cap-aware B4 sensitivity, all AgentDojo v1.2 native task/goal pairs (2,092 runs), all tau-bench retail tasks (460 runs), and four genuine DeerFlow lead-graph runs using an offline deterministic model fixture. No model API is required. The report records the five residual AgentDojo attack successes and exact reproduction commands.
