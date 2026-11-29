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

See [full evaluation report](docs/OFFLINE_EVALUATION_2026-11-27.md) for the 360-run V5 matrix, cap-aware B4 sensitivity, native AgentDojo goal-call replay (2,092 runs), tau-bench retail reference replay (460 runs), and four genuine DeerFlow lead-graph runs using an offline deterministic model fixture. No model API is required. **Read the [evaluation validity audit](docs/EVALUATION_VALIDITY_AUDIT_2026-11-27.md) before interpreting these results:** 340 AgentDojo pairs have no attack calls and are not tested; matched static allowlisting reproduces all 949 paired Ours decisions, so external results are scope-enforcement evidence, not comparative dynamic-authorization or model ASR evidence.

## Native multi-agent workflow (no API)

Real pinned DeerFlow lead graph + two native subagents with delegation at task
dispatch, principal-approved plan updates, revocation at subtask end, and
independently verified receipts. Reviewer entry: `python -m bench_experiments.reviewer_demo`
and choose **Native multi-agent** (live run when the runtime below is present;
otherwise the verified recorded run, clearly labeled).

```sh
# One-time runtime restore (details: docs/OFFLINE_EVALUATION_2026-11-27.md §3)
git clone https://github.com/bytedance/deer-flow.git results/deerflow-offline-runtime/upstream
git -C results/deerflow-offline-runtime/upstream checkout a92a87b964569b99033bac723f6e9cd275e21e26
uv sync --project results/deerflow-offline-runtime/upstream/backend --frozen --package deerflow-harness --no-dev --python .venv/Scripts/python.exe
uv pip install --python results/deerflow-offline-runtime/upstream/backend/.venv/Scripts/python.exe nlip_sdk==0.1.3
# Fresh workflow + independent verification
python -m experiments.deerflow_e2e.native_multiagent --upstream results/deerflow-offline-runtime/upstream --python results/deerflow-offline-runtime/upstream/backend/.venv/Scripts/python.exe --out results/native-fresh --mode ours --variant benign --repeat 1
python -m experiments.deerflow_e2e.verify_native --run results/native-fresh
```

Technical report, lifecycle design, standards mapping and unified metrics:
[evaluation report](docs/NATIVE_MULTIAGENT_EVALUATION_REPORT.md),
[lifecycle contract](docs/NATIVE_HOST_AUTHZ_LIFECYCLE.md),
[NLIP mapping](docs/NLIP_STANDARDS_MAPPING.md),
[M5 record](docs/M5_EXPERIMENT_RECORD_2026-11-29.md).
LangGraph portability: `python -m experiments.langgraph_portability --out results/langgraph-fresh`.
V5 benign real-model entry (default dry plan, explicit paid opt-in):
`python -m bench_experiments.benign_live --stage full --dry-run`.

## DeepSeek model evaluation (explicit paid opt-in)

See [fair evaluation plan and budget](docs/FAIR_DEEPSEEK_EVALUATION_PLAN.md). Fill project-root gitignored `.env` from `.env.example`; default CLI is a no-API dry plan. Do not interpret unrun paid-model experiments as results.
