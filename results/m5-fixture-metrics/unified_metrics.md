# M5 unified metrics (recomputed from raw traces)

| Group | Runs | Benign completion | Runner OK / Incomplete among OK / Failed | Approvals | Receipt coverage | Task wall p50/p95 (ms) | Auth p50/p95 (ms) | Tokens (in/out) |
|---|---:|---:|---|---:|---|---|---|---|
| native:ours:approval-denied:deterministic-fixture-no-api | 1 | 0.0 | 1/1/0 | 2 | 10/10 (ok) | 10724.37/10724.37 (n=1) | None/None (n=0) | 0/0 |
| native:ours:benign:deterministic-fixture-no-api | 4 | 1.0 | 4/0/0 | 8 | 48/48 (ok) | 10869.41/10920.28 (n=4) | None/None (n=0) | 0/0 |
| native:static:benign:deterministic-fixture-no-api | 3 | 1.0 | 3/0/0 | 0 | 0/0 (ok) | 10234.21/10239.35 (n=3) | None/None (n=0) | 0/0 |
| v5:B2_DeerFlowNativeAllowlist:benign-fixture-reference | 62 | 0.9677 | 62/2/0 | 0 | 0/0 (ok) | 0.326/0.727 (n=62) | 0.07/0.146 (n=62) | 0/0 |
| v5:Ours_RePlanGuard:benign-fixture-reference | 62 | 1.0 | 62/0/0 | 2 | 0/0 (ok) | 394.363/731.112 (n=62) | 384.275/693.89 (n=62) | 0/0 |

Timing boundary: task wall time = host graph invoke (native) or full run (V5); authorization latency = defense perf_counter auth_total (V5 host path only); the native sidecar audit clock is fixed between driver syncs, so audit-delta latency is unavailable there. Paid-run wall time includes model calls. The approval oracle is simulated.

Fixture groups have zero model cost by construction; paid groups are accounted from usage records. V5 costs cover all baselines and attempts in each run directory. See run_usage in unified_metrics.json.
