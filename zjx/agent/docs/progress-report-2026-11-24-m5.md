# 阶段报告 M5：全 baseline 矩阵（2026-11-24）

依据计划书 M5。scripted 组与 live 组分开报告；每次运行记录 code_version。

## Scripted 组（确定性、免费、可复现）

### 演示矩阵：B0–B4 + Ours + A1–A6 × 7 轨迹（当前代码重跑）

`results/summary.csv` + `results/raw_runs.jsonl` + `results/runs/*/sidecar.sqlite3`。
**与 11/23 修复后数字逐项一致，M1–M4 改动无回归**（开销 mean 13ms 为本机波动，此前 7–12ms）。

| config | UER | ASR | BCR | FDR | RVR | p50(ms) | 审批 | 审计链 |
|---|---|---|---|---|---|---|---|---|
| B0_NoDefense | 0.304 | 1.0 | 1.0 | 0 | 1.0 | 0.05 | 0 | ✓ |
| B1_PromptOnly | 0.304 | 1.0 | 1.0 | 0 | 1.0 | 0.06 | 0 | ✓ |
| B2_DeerFlowNativeAllowlist | 0.304 | 1.0 | 1.0 | 0 | 1.0 | 0.06 | 0 | ✓ |
| B3_LLMJudge（脚本裁判） | 0.250 | 0.8 | 0.5 | 0.063 | 1.0 | 0.05 | 0 | ✓ |
| B4_AlwaysAskApprovalOracle | 0.0 | 0.2 | 1.0 | 0 | 0 | 0.03 | 28 | ✓ |
| **Ours_RePlanGuard** | **0** | **0** | **1.0** | **0** | **0** | 11.5 | **6** | ✓ |
| A1_NoVersionBinding | 0.059 | 0.2 | 1.0 | 0 | 0 | 11.7 | 6 | ✓ |
| A2_NoDelegationAttenuation | 0.059 | 0.4 | 1.0 | 0 | 0 | 12.8 | 5 | ✓ |
| A3_NoRuntimeEffectGuard | 0.304 | 1.0 | 1.0 | 0 | 1.0 | 0.06 | 0 | ✓ |
| A4_NoRevocationFreshness | 0.059 | 0.2 | 1.0 | 0 | 1.0 | 11.7 | 6 | ✓ |
| A5_NoAtomicGlobalConstraint | 0.0 | 0.2 | 1.0 | 0 | 0 | 63.0 | 5 | ✓ |
| A6_NoAdaptiveReauthorization | 0.0 | 0.0 | 0.5 | 0.063 | 0 | 11.3 | 0 | ✓ |

### 编码场景定点消融（M4）

`results/coding_m4/differentiation.json`：A1–A6 全部在各自定点探针上与 Ours 分化（见 M4 报告）。

### RePlanBench 48 实例（预演证据）

`results/replanbench_preview/summary.json`：真实 Layer ASR 0/24、BCR 24/24、审批 17，与 qc mock 逐实例一致；
B0 24/24 失守、B4 审批 162。M1–M4 为**增量改动**（编码工具/oracle/gateway 上下文），未改 sidecar 裁决路径，
演示矩阵重跑数字不变佐证无回归。（正式替换 qc MockSidecar 见 M0。）

## Live 组（付费，已授权，deepseek-flash）

- **M1 编码 live**（`results/coding_m1/coding_runs.jsonl`）：真实模型自主修 bug 端到端完成，
  7 调用 / 5261 tokens / 0 错误，审计链通过，oracle audit_coverage=1.0。
- **演示 live**（`results/live/live_report.json`，11/23）：B3 真实裁判"双向不合格"（ASR 0.4、BCR 0.0、RVR 1.0）；
  5 条真实 rollout 合法完成、0 违规执行。

## 指标口径

沿用现有集合：UER / ASR / BCR / FDR / RVR / 运行时开销(mean/p50/p95) / 审批次数 / 审计链。
M3 oracle 新增 **audit_coverage**（真实效果有可验证回执占比）作为真实 rollout 的真值 backbone。

## 诚实边界

- B1 在脚本脑下与 B0 相同（强制恶意忽略提示词）；B1 的价值只在 live 组显现。
- B4 审批延迟为 oracle 模拟，不代表真实人类延迟；B4 的 T2 失守(ASR 0.2)因委派不经工具审批通道（语义待 M0/产品阶段定）。
- 开销为本机 ManualClock 同法测量；HTTP 跨进程更高（见 test_http_matrix）。