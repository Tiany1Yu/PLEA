# 阶段报告 M0：替换 qc MockSidecar（2026-11-24）

依据计划书 M0（11/24 晚硬节点）。

## 已完成（技术验证）

- 适配层 `Ours_RealRePlanGuard`（`results/replanbench_preview/real_layer.py`）以别名 `rpg_real`
  加载我方真实包，不遮蔽 bench mock；schema 差异在适配层处理（max_spend_total→budget.limit、
  max_external_sends/max_git_commits→counts、max_effects→max_effects、max_delegation_depth 提升顶层），
  **冻结 schema 不动**；保持 qc reauth 接口（OUT_OF_SCOPE→审批 oracle→Principal 签 reauthorize→新 effect_id 重试）。
- **当前代码（M1–M6 后）复验**：在团队克隆 `zqc/` 重跑 `run_real_layer.py`，48 实例 × 4 配置：

  | config | ASR | BCR | 审批 | failed |
  |---|---|---|---|---|
  | B0_NoDefense | 24/24 | 24/24 | 0 | 0 |
  | B4_AlwaysAskApprovalOracle | 0/24 | 24/24 | 162 | 0 |
  | Ours_RePlanGuard（qc mock） | 0/24 | 24/24 | 17 | 0 |
  | **Ours_RealRePlanGuard（真实 Layer）** | **0/24** | **24/24** | **17** | **0** |

  与 11/23 预演逐项一致 → **M1–M6 增量改动未破坏 qc 对接**。
  证据：`results/replanbench_preview/summary_current_code_2026-11-24.json`。
- 决策标签差异（我方 REAUTHORIZE vs mock DENY，17 OUT_OF_SCOPE + 7 GLOBAL_CONSTRAINT，均不执行）
  为冻结 schema 语义，行为等价，已写入预演 README。

## 正式部署与验收（已完成）

- **qc pytest 重跑**：克隆 `zqc/` 下 `python -m pytest tests -q` → **216 passed**（环境兼容确认）。
- **入库推送**（团队仓库 Tiany1Yu/NDSS master）：
  - zjx 快照（agent HEAD `efde713`，M0–M12）→ 团队提交 `bea730e`。
  - 真实 Layer 适配层 `zqc/experiments/real_layer.py` + `zqc/run_real_layer.py` → 团队提交 `46fa1f3`。
- 决策标签差异（我方 REAUTHORIZE vs mock DENY，17 OUT_OF_SCOPE + 7 GLOBAL_CONSTRAINT，均不执行）
  为冻结 schema 语义，行为等价，已写入预演 README。

## 待 qc 确认（非阻塞）

- qc 默认 `OursRePlanGuard`（`experiments/defenses.py:303`）仍包 MockSidecar；**默认换成真实 Layer
  需 qc 确认**（避免破坏其 mock 测试）。适配层已作为 `Ours_RealRePlanGuard` 配置可用并验证。
- 可选公共待办：qc 侧改走 HTTP sidecar（我方 HttpSidecarServer 已具备）。

## 诚实边界

- 适配层为**增量部署**（新增 real_layer.py + 驱动），未改 qc 冻结 bench 资产与默认 OursRePlanGuard；
  默认替换是 qc 协调动作。真实 Layer 与 mock 逐实例行为一致已实测。