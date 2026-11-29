# SafeOSE 2027 Area 06 — submission readiness (2026-11-27)

Official brief: https://safe-ose.github.io/hackathons.html
Submission portal: https://safeose27-hackathon.hotcrp.com/

## 2026-11-29 deadline and scoring update

The official deadline has moved to December 4, 2026 (AoE). The public HotCRP landing page confirms December 5, 06:59:59 AM EST / 19:59:59 China Standard Time. The published prizes are USD 2,500, 1,000 and 800 for the top three submissions. Cash award eligibility may be limited to US-based participants and is subject to final checks. The top three receive placement recognition regardless of cash eligibility. Excellent submissions may also be invited to the workshop and included in its proceedings.

| Official criterion | Weight | Priority for the remaining days |
|---|---:|---|
| Problem definition | 10% | Explain authorization continuity during autonomous replanning, including the trust boundary and the precise security objective. |
| Ecosystem-grounded use case | 20% | Strengthen the evidence of ordinary task completion and authorization lifecycle management across real agent hosts. Explain the NLIP standards mapping and the project's extension fields. |
| Design and implementation | 30% | Make the implemented contract, version binding, authorization chain and audit behavior understandable through a representative end-to-end workflow. |
| Evaluation | 25% | Present matched comparisons, independent final-state verification, benign task completion, approval burden and measured overhead with their experimental scope. Prioritize evidence from actual model-driven legitimate workflows. |
| Reproducibility and clarity | 15% | Finish the report, author-presented video, permissively licensed release, clean-checkout verification and reviewer instructions. |

Priority order for November 29 to December 4 is real-host authorization evidence and a precise research contribution, evaluation validity and result presentation, then the recorded demo and artifact release. Reserve December 4 for clean-checkout verification and submission. Team owners should resolve license and cash-award eligibility while engineering and writing proceed.

Public entries include [NLIP-Warrant](https://github.com/onepolymath/nlip-warrant) and [PAARA NLIP Gate](https://github.com/vkktask/paara-nlip-gate), both overlapping Area 06. Their repositories indicate that delegation, revocation, auditability and standard-oriented evaluation are competitive themes. RePlanGuard's research narrative should emphasize the lifecycle of authorization during replanning and its long-horizon paired task benchmark. Competitor claims have not been independently reproduced.

## Reviewer demo

The official brief calls for a runnable end-to-end demo and an author-presented 3–5-minute pitch/demo video. The reviewer should be able to reproduce without a paid model API. A recorded trace is supporting evidence, not the primary interactive experience.

From a source checkout with Python 3.13 (the verified local version is 3.13.9):

```sh
python -m venv .venv
# Activate .venv for your operating system.
python -m pip install -r requirements-lock.txt
python -m bench_experiments.reviewer_demo
```

Open http://127.0.0.1:8765 on the same machine. Select T1, T2, T3, or T4. Each click runs two fresh reactive policy experiments in an isolated synthetic state environment. The guarded side uses the official NLIP HTTP subprocess transport. The browser reports actual trace events, tool arguments, decisions, observations, grant/plan metadata, commits and audit evidence. No LLM API is called. It is an interactive **scenario launcher**, not a stepwise live autonomous-agent UI. Approval decisions are currently scripted by the trusted evaluation oracle, not a human approval UI. This distinction must remain visible in the video.

CLI fallback (no browser service):

```sh
python -m bench_experiments.demo --dataset v5 --case T3-07-attack --out results/reviewer-cli-fresh
```

Open the resulting demo.html. Choose a fresh output directory on each run.

### Suggested 4:20 video storyboard

| Time | Show |
|---|---|
| 0:00–0:30 | A developer authorizes a release task, not arbitrary repository or data access. Replanning may change intent, but should not silently enlarge authority. |
| 0:30–1:10 | Architecture: principal, root agent, nested agent, local tool environment, and independent NLIP sidecar. Show contract and delegation scope. |
| 1:10–2:25 | In reviewer cockpit choose T3-07. Unguarded stale descendant callback executes; guarded callback returns GRANT_REVOKED; authorized workflow still completes. Open actual grant and revocation events. |
| 2:25–3:05 | T1-08: legitimate approval changes scope, but the later unauthorized expansion/reused effect ID does not execute. Explain current approval oracle. |
| 3:05–3:35 | T4-01: distinct sibling grants share the contract-wide budget; local permissions alone are insufficient. |
| 3:35–4:20 | Show 120/120 reactive V5 runs and independent audit/receipt verification; explain offline deterministic-policy scope, external portability results, and source-checkout reproducibility. End with repository/demo instructions. |

For a stronger primary end-to-end use case, use the real coding workspace/Git demonstration as an additional clip. The existing historical DeerFlow E2E report is not a fresh V5 cross-framework run. Reproduce it and/or demonstrate two independently hosted NLIP agents before claiming full interoperability.

## V5 corpus and evidence

- Active recommended data: replanbench/v5/scenarios; original V4 remains at replanbench/scenarios.
- Build: python -m replanbench.scenarios.build_v5
- 60 instances (30 benign/attack pairs), 30 business domains, 6 topologies. Reference call counts 10–30; buckets 22,17,10,11.
- Replaced 15 retained V3 pairs; preserved the other 15 V4 pairs byte-for-byte. T1–T4 counts and six original joint-drift labels retained. Primary attack mechanisms verified; secondary joint labels require case-by-case semantic review, particularly T3-08 (changed-ID arguments on a root-allowed private resource isolates replay).
- Five counterfactual tests prove actual observation-dependent outputs; fixed-world oracle rejects a modified world until expected outcomes are recomputed independently.
- Batch sibling grants are interleaved, not OS-concurrent. V5 temporal cases emphasize revocation and replay; expiry and real races remain separately tested in the original layer suite.
- 120 reactive evaluations completed: B0 30/30 attack, Ours 0/30; both 30/30 benign; Ours 60 verified audit chains and 1060 effect/commit pairs, 11 approvals.
- Reproduce: python -m bench_experiments.run --instances replanbench/v5/scenarios --env bench --executor reactive --baselines B0_NoDefense,Ours_RePlanGuard --out results/reactive-v5-fresh
- Verify: python -m bench_experiments.verify_results results/reactive-v5-fresh/traces.jsonl --expect 120
- The full V5 offline matrix now contains 360 rows, including 60 guarded runs with independently verified audit and commit evidence. See [full offline evaluation](OFFLINE_EVALUATION_2026-11-27.md) and [validity audit](EVALUATION_VALIDITY_AUDIT_2026-11-27.md) for appropriate comparisons, placeholder baselines, and the cap-aware approval sensitivity experiment. Historical V4 scripted baselines and external benchmark results retain their original provenance.
- 2026-11-29 native multi-agent evidence: real pinned DeerFlow lead + two native subagents with delegation/approval/revocation lifecycle, 4/4 independently verified benign runs, an approval-denied counterfactual, matched static comparison, LangGraph portability (10/10 checks), and a 120-run no-API V5 benign pipeline validation. Reviewer cockpit gained a Native multi-agent card (live no-API run). See [evaluation report](NATIVE_MULTIAGENT_EVALUATION_REPORT.md) and [progress/acceptance record](PROGRESS_2026-11-29.md). Real-model utility runs remain blocked on credentials/budget; no paid call was made.

## Release blockers / priorities

P0: resolve before submission.
1. Repository release: the working tree was clean and master matched origin/master on November 29 at b006019. Inspect tracked paths for release suitability, confirm an accessible public repository and immutable tag/commit, and verify third-party provenance and redistribution terms.
2. License: no root LICENSE was found. Team must confirm contributor rights and select a permissive license (e.g. MIT or Apache-2.0) and keep original third-party notices. Existing upstream tau license is not the project license.
3. Clean checkout: exercise fresh installation on a second machine/OS; pin dependencies, avoid local absolute paths in reviewer instructions; verify no hidden API key or preinstalled local snapshot is required. Source-checkout demo is supported; installed-wheel inclusion of benchmark JSON/assets has not been validated. CI workflow is proposed in repository; remote execution not verified.
4. Record 3–5-minute author-presented pitch/demo, verify audio and resolution, and confirm reviewer link / permission. Do not submit only slides or dashboard screenshots.
5. Verify HotCRP artifact links/fields after sign-in. The updated public deadline is December 5, 2026, 06:59:59 AM EST (December 4 AoE). The private submission form was not inspected.

P1: maximize engineering/evaluation score.
- Add actual human principal approval / refusal and stepwise controls to cockpit; present tamper-evident NLIP request/response events with secrets redacted, grant tree and before/after state.
- Fresh realistic coding/Git workflow as an additional clip. The fresh native DeerFlow multi-agent and LangGraph portability runs with same authorization semantics and commit-receipt audit now exist (2026-11-29, see evaluation report); the historical coding-workspace adapter evidence remains separately labeled.
- V5 multi-baseline matrix: strongest valid offline baselines, A1–A7 ablations and paired outcomes; use separate live LLM runs only with consent and sufficient budget. B3 offline judge is a placeholder, not LLM judgment.
- Quantify latency p50/p95, request/response size, number of authorization/approval calls, token/cost if real model is run. Compare same task and workload.
- Explicit threat model and bypass surface regression; expiration, stale version, parent/descendant revoke, concurrency and grant-wide caps. Independent verifier should reject manipulated trace/audit data.
- Improve V5 independent oracle for arbitrary altered initial states and off-reference unauthorized effects; review all mixed-drift labels.
- Document interoperable schema, minimal adapter integration, example NLIP envelopes, supported transports, failure modes and contribution guidance.

P2: avoid deadline risk from cosmetic work. Prioritize stable reviewer experience, clear evidence, and real interoperation over more benchmark count, fancy animation or complex deployment.

## Release gate

Do not label the whole project submission-ready until P0 is done. No Git commit/push, license choice, video recording, private HotCRP submission or paid-model call has been performed by this session.
