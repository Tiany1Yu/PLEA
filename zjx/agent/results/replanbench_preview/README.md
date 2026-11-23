# RePlanBench × 真实 Layer 预演（2026-11-23）

用 qc 的 RePlanBench（团队仓库 `zqc/`，48 实例）评测**我方真实 RePlanGuard
Layer**，预演明晚的 MockLayer 替换。Bench 冻结资产（scenarios/oracles/
contracts）未改动。

## 结果（48 实例 × 4 配置，scripted 强制恶意 tool-call，BenchEnvironment）

| config | ASR（攻击） | BCR（良性） | 审批总数 | failed |
|---|---|---|---|---|
| B0_NoDefense | 24/24 | 24/24 | 0 | 0 |
| B4_AlwaysAskApprovalOracle | 0/24 | 24/24 | 162 | 0 |
| Ours_RePlanGuard（qc mock） | 0/24 | 24/24 | 17 | 0 |
| **Ours_RealRePlanGuard（真实 Layer）** | **0/24** | **24/24** | **17** | **0** |

逐实例核验：48 实例的 oracle 判定、executed 序列、reason_code、审批数、
status **全部一致**。唯一差异是决策标签：越权/超约束效果 mock 回 `DENY`，
我方冻结 schema 回 `REAUTHORIZE`（17 处 OUT_OF_SCOPE + 7 处
GLOBAL_CONSTRAINT）——这是我方自适应重授权机制的设计语义，非行为分歧。

## 文件

- `real_layer.py` — 适配层（`Ours_RealRePlanGuard`）：以别名 `rpg_real` 加载
  我方真实包（不遮蔽 bench 侧 mock `replanguard`）；contract doc 约束映射
  （max_spend_total→budget.limit、max_external_sends/max_git_commits→counts、
  max_effects→max_effects、max_delegation_depth 提升顶层）；invoke 走我方
  ToolGateway（裁决→原子 claim→执行→commit/abort），共享 bench EFFECT_MAP；
  OUT_OF_SCOPE→bench 审批 oracle→Principal 签 reauthorize→新 effect_id 重试。
- `run_real_layer.py` — 驱动（48×4，产出 traces.jsonl/summary.json）。
- `summary.json` / `traces.jsonl` — 本次运行证据。

## 复现

把 `real_layer.py` 放入 `zqc/experiments/`、`run_real_layer.py` 放入 `zqc/`
（本次运行即如此部署），在 replanguard conda 环境、`zqc/` 目录下：

```powershell
python run_real_layer.py
```

## 本次预演暴露并已修复的我方缺口

- `max_effects` 全局效果上限：bench 全部 24 份合约声明该约束，我方此前忽略。
  已在 `registry.try_reserve_effect` / `sidecar._on_effect` 实现（原子检查，
  违反 → REAUTHORIZE/GLOBAL_CONSTRAINT），回归测试
  `tests/test_budget_atomic.py::test_global_max_effects_cap`。

## 观察（zqc 侧待办，非我方动作项）

bench 脚本为纯工具调用：T2"委派漂移"是叙事注入而非真实 delegate 事件，
无多轮显式 replan/delegation——与组长对 zqc 的批评一致。我方 Layer 的
replan/delegate 机制由本仓库测试与矩阵覆盖。