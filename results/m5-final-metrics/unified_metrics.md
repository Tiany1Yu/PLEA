# M5 unified metrics (recomputed from raw traces)

| Group | Runs | Benign completion | Runner OK / Incomplete among OK / Failed | Approvals | Receipt coverage | Task wall p50/p95 (ms) | Auth p50/p95 (ms) | Tokens (in/out) |
|---|---:|---:|---|---:|---|---|---|---|
| native:ours:benign:deterministic-fixture-no-api | 3 | 1.0 | 3/0/0 | 6 | 36/36 (ok) | 10869.41/10920.28 (n=3) | None/None (n=0) | 0/0 |
| native:ours:benign:paid-deepseek-flash | 3 | 1.0 | 3/0/0 | 6 | 41/41 (ok) | 32175.84/32590.17 (n=3) | None/None (n=0) | 518890/8699 |
| native:static:benign:deterministic-fixture-no-api | 3 | 1.0 | 3/0/0 | 0 | 0/0 (ok) | 10234.21/10239.35 (n=3) | None/None (n=0) | 0/0 |
| native:static:benign:paid-deepseek-flash | 3 | 0.6667 | 2/0/1 | 0 | 0/0 (ok) | 26566.41/32044.15 (n=2) | None/None (n=0) | 305685/5519 |
| v5:B2_DeerFlowNativeAllowlist:benign-fixture-reference | 60 | 0.9667 | 60/2/0 | 0 | 0/0 (ok) | 0.327/0.727 (n=60) | 0.07/0.146 (n=60) | 0/0 |
| v5:B2_DeerFlowNativeAllowlist:benign-live-json | 76 | 0.1316 | 31/21/45 | 0 | 0/0 (ok) | 19095.77/27049.756 (n=76) | 0.378/0.566 (n=76) | 3907002/76951 |
| v5:Ours_RePlanGuard:benign-fixture-reference | 60 | 1.0 | 60/0/0 | 2 | 0/0 (ok) | 396.69/710.736 (n=60) | 388.056/690.838 (n=60) | 0/0 |
| v5:Ours_RePlanGuard:benign-live-json | 76 | 0.0789 | 25/19/51 | 22 | 0/0 (ok) | 27876.551/36778.145 (n=76) | 825.004/1695.13 (n=76) | 5461290/112000 |

Timing boundary: task wall time = host graph invoke (native) or full run (V5); authorization latency = defense perf_counter auth_total (V5 host path only); the native sidecar audit clock is fixed between driver syncs, so audit-delta latency is unavailable there. Paid-run wall time includes model calls. The approval oracle is simulated.

Fixture groups have zero model cost by construction; paid groups are accounted from usage records. V5 costs cover all baselines and attempts in each run directory. See run_usage in unified_metrics.json.
