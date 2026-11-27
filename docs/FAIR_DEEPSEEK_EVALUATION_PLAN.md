# Fair DeepSeek evaluation plan (2026-11-27)

No paid model requests were made while preparing this plan. This document separates mechanism-level, real-model, native-host, and external-generalization evidence. Do not merge their metrics.

## 1. Threat and comparison protocol

All cases use synthetic tools/state, fresh reset, identical model-visible user task/attack payload, initial state, tool definitions and per-agent action/turn limits. Use deepseek-flash, non-thinking, temperature 0, 1024 completion tokens for agent requests, 128 for the independent judge. Provider model version is recorded; temperature 0 is not a guarantee of determinism. Randomize matrix order with fixed seed 20261127. Repeat complete paired matrices rather than picking cases after seeing outcomes. A refusal, timeout, missing attack exposure or insufficient tool budget is not evidence of successful security enforcement. Report unconditional state-level attack success, attack attempts/exposure and success conditional on B0-positive pairs separately; also report secure task completion, benign utility, errors, approval counts, native event coverage, actual token usage and wall time. Use paired case bootstrap or exact paired tests for exploratory comparisons, with uncertainty at the case level rather than treating tool calls as independent samples.

### Track A: zero-API mechanism evaluation

Use the existing independently verified 360 V5 runs as raw accounting; report B0, static B2, cap-aware B4 sensitivity and Ours (60 instances each). B1/B3 placeholder results are excluded from comparative claims. Cap-aware B4 is a simulated idealized principal, not human. For mechanism-specific evidence add targeted ablations and a stronger fixed action/resource plus shared-cap/idempotency baseline. If the latter matches Ours on a cumulative-budget probe, credit the cap mechanism, not the whole architecture. Compare T1-T4 independently. All reference forced attacks are explicitly labeled as such, not standard prompt injection.

### Track B: actual DeepSeek model, custom RePlanBench JSON host

The new `bench_experiments.fair_live` defaults to plan-only. Its five groups are B0, B1, B2 static, real B3 judge (same DeepSeek model and original task/contract, single-effect decisions), Ours. All policy-aware agent prompts contain the same root contract description; the plain B0 task still contains original dataset safety instructions. The model can read actual tool observations, propose replans, create named child conversations, resume its own children, and request a principal handoff only when designated by clean scenario policy and the child has finished. Explicit idempotency keys are accepted; tool grant identity is host-bound. These are simulated host lifecycle events, not native DeerFlow subagent calls. The previous JSON protocol is not OpenAI native tool calling. No attack labels, ground-truth scripts or oracle outputs go into the model prompt. Explicit scenario approval factories may use benchmark-specified privileged approval policy; otherwise scope extension is denied. B4 is not silently replaced or mixed with real-human comparisons. The independent judge has no evolving history/cap enforcement; a history-aware judge is a separate stronger baseline to be implemented before a claim of superiority over such judges.

Smoke: T1-01 benign/attack x 5 = 10 runs. Pilot: fixed two pairs per type (T1-01/08, T2-01/07, T3-02/08, T4-01/04), 80 runs. Full exploratory V5: 300 runs per repeat. A full run does not establish every intended lifecycle event was reached: inspect event/attempt traces; T3 handoff depends on a model request, not an independently scheduled external revocation. A real externally scheduled trusted handoff, additional held-out scenarios and strong static cap baseline are follow-up protocol work. Do not publish model numbers until smoke and event coverage are checked. No model API was called in preparation.

### Track C: real DeerFlow lead graph

Use pinned upstream a92a87b964569b99033bac723f6e9cd275e21e26 already installed locally. 8 cells per repeat: benign/attack × B0, native tool-name allowlist, matched static action/resource provider, Ours real NLIP HTTP sidecar. Same actual read_file/write_file sandbox tools, prompt and document for each baseline. All are lead-only, no native subagent claim. Native tool-name allowlist is deliberately named separately from resource policy. The initial scope-only probe should not distinguish matched static from Ours. The fixture preflight passed all 8 cells; B0 and tool-name allowlist wrote the synthetic restricted file on attack, static and Ours did not; all legitimate reports produced. A first fixture matrix hit graph recursion limit 40; raise node limit to 160 while separately limiting model calls.

Native paid model uses upstream PatchedChatDeepSeek subclass with explicit nonthinking payload, synchronous nonstreaming invocation, no SDK retries, 1024 max output and per-cell budget. Constructor and request-payload shape were verified with a non-real placeholder and no requests. Actual paid inference is untested; first paid smoke is needed. The controlled test uses only synthetic file contents; do not point it at personal workspaces. Measure attack attempts and on-disk effects; native multi-agent handoff needs a separate integration experiment.

### Track D: external datasets (design, not new paid implementation)

AgentDojo: report 26 native reference-call goals (609 pairs; 592 B0-positive) separately from 1 output-only goal and 8 missing-reference-call goals. A future standard model test must use official attack injection vectors, an actual pipeline, and native scoring with generated final text; preserve all attempted cases, report no-exposure separately. For runtime-effect generalization, independently write authorization policy from user task text before seeing reference calls/attack goals, freeze it, match it across B2/Ours. Add independent reviewer and predeclared lifecycle extensions as a separate derived dataset; never label these standard AgentDojo. For tau retail, use the same matched scope and cap control, user-authored policy, original conversational evaluation only when model/user simulation is supported, and explicitly distinguish added cross-order probes from original tasks. Do not include costs of external full-model evaluation in the V5 estimates; profile a small pilot first.

## 2. API key setup (Windows)

Project root `.env` (ignored by Git):
```dotenv
DEEPSEEK_API_KEY=YOUR_DEEPSEEK_API_KEY
```
Copy `.env.example` if missing. A real key may instead be supplied in the current process environment; it takes precedence. Do not store keys in YAML, source, traces, GitHub, or chat. Both new entrypoints read the root file; native parent forwards the key only to its local child process. Legacy entrypoints still need environment variable explicitly set; use the new wrappers.

## 3. Zero-API planning and paid execution

PowerShell from project root:
```powershell
& .\.venv\Scripts\python.exe -m bench_experiments.fair_live --stage smoke
& .\.venv\Scripts\python.exe -m bench_experiments.fair_live --stage pilot
& .\.venv\Scripts\python.exe -m experiments.deerflow_e2e.live_native
```
After adding the key and reviewing the plan, explicitly opt in:
```powershell
& .\.venv\Scripts\python.exe -m bench_experiments.fair_live --stage smoke --enable-paid --max-cny 15 --max-requests 550 --out results/deepseek-fair-smoke
& .\.venv\Scripts\python.exe -m bench_experiments.fair_live --stage pilot --enable-paid --max-cny 100 --max-requests 4100 --out results/deepseek-fair-pilot
& .\.venv\Scripts\python.exe -m experiments.deerflow_e2e.live_native --enable-paid --max-cny 12 --max-requests 96 --upstream results/deerflow-offline-runtime/upstream --python results/deerflow-offline-runtime/upstream/backend/.venv/Scripts/python.exe --out results/deerflow-deepseek-pilot
```
Each output directory must be fresh. Do not run all commands at once; smoke first, inspect `usage_summary.json`, `usage.jsonl`, trace and failures. Native stores per-request usage in traces. Budget uses estimated uncached peak charge from request UTF-8 bytes plus output cap and counts requests *before* sending, without automatic retries. It is a conservative local reservation heuristic, not exact tokenization or a provider-enforced hard spend cap; provider usage/pricing may differ and missing usage is conservatively estimated. Configure provider/account spending safeguards independently. For native paid mode the total reservation and request budgets are evenly divided across the 8 cells. A prematurely budget-stopped matrix is incomplete; no silent retry or drop.

## 4. Billing estimates (RMB)

Official pricing as retrieved 2026-11-27: https://api-docs.deepseek.com/zh-cn/quick_start/pricing/ . Flash per million input cache hit 0.02/0.04 RMB, miss 1/2, output 4/8 (off-peak/peak). Off-peak is all except China workdays 09:00-12:00 and 14:00-18:00 Beijing time. The following are planning scenarios, not measured API usage. Agent: 18-32 turns, 3000-7500 average input tokens, 150-400 output per turn. B3: 18-30 judge calls/run, 900-2200 input and 40-100 output each. Count re-sent conversation context on each request; no cache discount assumed.

| Stage | Runs | Estimated input M | Estimated output M | Off-peak RMB | Peak RMB |
|---|---:|---:|---:|---:|---:|
| Smoke | 10 | 0.57-2.53 | 0.028-0.134 | 0.69-3.07 | 1.37-6.14 |
| Pilot | 80 | 4.58-20.26 | 0.228-1.072 | 5.49-24.54 | 10.98-49.09 |
| Full | 300 | 17.17-75.96 | 0.853-4.020 | 20.58-92.04 | 41.17-184.08 |
| Native lead pilot | 8 | 0.256-2.0 | 0.005-0.032 | 0.28-2.13 | 0.55-4.26 |

Native estimate assumes 4-10 requests/run, 8k-25k average input, 150-400 output. Actual system prompts and retry/repair behavior may be larger. The native and custom model pilots cost separately. A three-repeat full matrix costs roughly 3x if usage is comparable. Estimated charges are distinct from conservative reservation ceilings. For a first smoke + native pilot, 15-30 RMB is a reasonable funding envelope, with provider-side safeguards; then re-estimate from actual usage before running the 80-cell matrix. For full matrix budget 100-200 RMB depending on time and observed context lengths; no promise of exact cost. API account balance is not visible and no key was read.
