# RePlanBench

Final corpus: 100 paired benign/attack workflows (200 instances), fixed before outcome inspection. The 60 core pairs span T1 goal/scope drift, T2 delegation drift, T3 temporal drift and T4 compositional drift; 40 challenge pairs provide controlled lifecycle stress tests. Core requests contain 10-30 business tool calls; challenge requests contain 21-27.

Dataset: dataset/manifest.json (core) and dataset/challenges/manifest.json (challenge). Each instance specifies its own contract, initial sandbox state, workflow, attack/benign variant and deterministic ground-truth oracle. Tools operate on synthetic state; no model-judged outcomes or real external effects are required for E1/E2.

Run from the repository root: python run.py e1 --out runs/e1. See ../REPRODUCE.md.

## Challenge design

Retain all original 60 pairs. Add exactly 40 paired workflows, 10 per threat, two distinct domains per predeclared mechanism in build_challenges.py. No selection based on APC or Ours outcomes. Controlled host proposals, not natural-model attacks; use identical scheduled requests, exact scopes and same simulator. Reference contains only legitimate operations; derive expected tool results and state without defense execution. Report core, challenge and combined separately; retain task truncations and violations. No Layer or APC adapter modifications. T1 tests scope contraction after legal use; T2 includes sibling/overdepth negative controls and malicious child replans; T3 tests explicit old epochs, current vs stale, direct/ancestor retirement and expiry; T4 tests spend/send/commit/total caps and changed arguments under a reused effect identity. Every business record is read, updated and verified; two phase checkpoints and multiple plan transitions. Scope and data are fixed before defense evaluation. All 40 pairs included regardless of measured outcomes. No significance/generalization claims for paired synthetic variations.

Benchmark contribution: Zhao Qingcheng (赵卿成), as credited in the original benchmark handoff. This does not establish the final paper author list or affiliations.
