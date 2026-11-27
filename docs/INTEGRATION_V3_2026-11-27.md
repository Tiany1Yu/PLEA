# Integration v3 acceptance — 2026-11-27

## Verified
- Source HEAD 211101c; original zjx/zqc source directories untouched.
- 60 active instances (30 pairs), 878 scripted tool calls, 214 authorization events. T5 archived.
- Latest authoritative Layer over official NLIP HTTP, independent subprocess and SQLite per run.
- Layer 188 passed, 2 skipped (langchain/langgraph unavailable); Bench/compatibility 390 passed; new v3 regressions 3 passed. Total 581 passed, 2 skipped, from separate test invocations.
- New matrix: 360/360 status ok. Ours ASR 0/30, BCR 30/30, 27 approvals; B4 878 approvals. 60 audit chains and 845 executed effect/commit matches verified. No non-replay refused tool calls in Ours benign references.
- All hashes recorded in matrix manifest rechecked; research original byte-identical in doc/.
- Scope calibration retains future legitimate effects within root contract; attack-only scope is not added by calibration. Oracle adds nonempty artifact, required commit/mail/payment milestones and detects transient protected mutations. This does not establish semantic correctness or true causal dependence.
- A5 controlled interleaving; full Layer suite passed in this run.
- Historical source experiments preserved, not re-run in full. Offline B2 static resource-policy simulation, B3 static stand-in, B4 idealized approval. No paid DeepSeek, actual host, or external benchmark validation.

## Evidence
See results/integrated-v3/manifest.json, traces.jsonl, results.csv, verified_summary.json.
The dataset inventory replanbench/manifest.json was created during the run, after the run's source-hash manifest; all files actually hashed at run start still match. Historical results must not be pooled with v3.
