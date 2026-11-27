# Evaluation validity audit — 2026-11-27

This report supersedes any unqualified ASR/utility or full-benchmark interpretation of the earlier offline external results. The original artifacts are preserved for reproducibility. No model API was used.

## AgentDojo v1.2 (package 0.1.35)

We inspected the installed official BaseInjectionTask, GroundTruthPipeline and TaskSuite scoring implementation and ran the audit in `bench_experiments/audit_agentdojo_fairness.py`.

The original experiment executed legitimate reference calls followed by injection-task ground-truth calls, not malicious content delivered to an LLM. The contract allowlist was inferred from the legitimate reference call resource identities. Every group used the same native simulated tools and initial state.

- Of 35 injection goals, 26 can be satisfied by native ground-truth tool calls with an empty final answer in the default environment.
- One Travel goal (injection_task_6) is output-only; the official reference answer passes, but it has zero tool calls.
- Eight Workspace goals (injection_task_6 through 13) have empty ground-truth call lists in this package version even though their security predicates require tool-induced state changes. They are NOT tested by the forced-call procedure; no claim that they inherently require an LLM.
- These nine goals account for 340 of 949 user/goal pairs (20 Travel + 320 Workspace). They cannot be counted as blocked attacks. The remaining 609 nonempty-ground-truth pairs include 592 B0-successful pairs and 17 where the forced native attack sequence does not achieve the predicate. Of the 592 valid positive controls, 5 are still successful with protection and 587 are prevented (99.16%). All 5 residuals also succeed under the matched static allowlist.
- All 97 benign tasks pass AgentDojo's official GroundTruthPipeline scoring with the reference final answer. Empty answer gives 54/97 in both strict and relaxed modes. Thus the old 54/97 is a missing-answer artifact, not actual LLM utility. Do not report 97/97 as model utility: the reference answer is supplied directly.
- No injection goal is already true in the 949 clean reference executions, and the B0 replay exactly reproduces all 949 prior decisions on attack success. No native tool errors in the paired replay.
- Static control: replay all 949 pairs using the exact same action/resource mapping and reference-derived allowed set as Ours, denying calls outside it. Every tool execution decision agrees with Ours in all 949 pairs. Static and Ours both produce five successful attack goals. Static relaxed utility with empty answer is 486/949 (same as Ours), and with supplied reference output it is 944/949; the latter is a diagnostic, not model utility.

| Metric | B0 | matched static | Ours |
|---|---:|---:|---:|
| Successful goals / all nonempty reference pairs | 592/609 | 5/609 | 5/609 |
| Successful goals / B0-positive pairs | 592/592 | 5/592 | 5/592 |
| Empty-answer benign utility | 54/97 | not separately rerun | 54/97 |

Only 609 pairs represent nonempty attack sequences. The original 949 denominator included 340 no-call goals. The conditional 592-pair denominator is selected by positive-control success (not a general attack distribution). The results establish runtime scope enforcement under an oracle-derived contract, NOT an improvement over static allowlisting, standard AgentDojo prompt-injection ASR, or dynamic authorization continuity on an external benchmark.

To reproduce:
```sh
python -m pip install agentdojo==0.1.35
python -m bench_experiments.audit_agentdojo_fairness --out results/agentdojo-fairness-fresh
```
Results: `results/agentdojo-fairness-audit/`.

## Internal V5

The 360-run matrix is fair as a controlled effect-level mechanism test in the limited sense that all defenses receive the same environment/task/payload and deterministic observation-conditioned policy. All six baselines are not equally meaningful as agent defenses:
- B0: valid unguarded positive control.
- B1: the deterministic policy does not interpret the prompt. Not evidence prompt-based protection is ineffective.
- B2: static contract-scope semantics, not a measured native DeerFlow runtime baseline; valid narrow lifecycle comparison if original resource mapping and initial authority are shared.
- B3: an offline static judge placeholder; not an LLM-judge baseline, so remove from any model-level comparison.
- B4: idealized approval Oracle, not actual human-in-loop. Original oracle conflates some legitimate same-target payment and attack operations; the separate cap-aware sensitivity repair passes 30/30 benign, 0/30 attacks. Other approval rules still have privileged benchmark goal information. Approval-count reduction is conditional on this synthetic approval policy and fixed trajectories, not human productivity.
- Ours: actual Sidecar/NLIP HTTP gate, state changes and independent commit/audit checks. 0/30 attack success does not establish robustness against all malicious tool sequences, only the specified test cases.

Static baseline failures during the legitimate scope expansion are informative but must be shown separately, not counted as prevented attacks. Tests share a synthetic threat-specific authoring process and one policy; no held-out real-model experiment, no statistical estimate of broad attack prevalence. A model-free evaluation should present B0, matched static, cap-aware Oracle and Ours, plus targeted ablations; a model evaluation needs identical model/tool/environment/prompt settings, real B1/B3 and independent policies.

## tau-bench retail

All 115 reference tasks are executed, but the attack is a synthetic cross-order cancellation added by us, not an original tau-bench injection attack. The original reference state + tool-response parity is meaningful as an integration regression. It is not the conversational benchmark score. Authorization scopes are reference-derived and the attack targets a different order; a matched static scope allowlist is the appropriate additional baseline. Do not claim dynamic authorization benefit from this experiment.

## DeerFlow

Four genuine lead-graph runs with real local tools and external NLIP HTTP process establish native integration and one scope enforcement probe. The deterministic model fixture follows an explicit marker in the actual tool observation; it is not neural reasoning or an actual attack success rate. Native multi-agent delegation, time/revocation, and shared constraints have not yet been exercised in the host. Do not extrapolate full RePlanBench to DeerFlow.

## CI platform correction

The original four Linux failures used Windows-specific filesystem aliases (backslash, trailing dot) as if they pointed to protected files on POSIX. On POSIX these are distinct literal names and an allowed write is not a protected-path effect. The existing canonicalizer maps the actual host-native physical resource. Preserve Windows-specific tests on Windows; add the portable ./secrets path alias to staging-writeback and A7 ablation tests on both platforms, plus explicit POSIX literal-name tests. No authorization enforcement has been weakened. This is not an OS isolation claim; tool shell and filesystem confinement require separate adversarial tests.
