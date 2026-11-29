# M5 — 实验执行与效率测量记录（2026-11-29）

任务书 [NATIVE_MULTIAGENT_AND_MODEL_EVAL_MILESTONES.md](NATIVE_MULTIAGENT_AND_MODEL_EVAL_MILESTONES.md) §M5。
统一指标由 `bench_experiments/unified_metrics.py` 从原始 traces **重算**，产物
`results/m5-fixture-metrics/{unified_metrics.json,unified_metrics.md}`。

## 1. 本轮实际完成的运行（全部无 API）

| 运行 | 目录 | 规模 | 结果 |
|---|---|---|---|
| 原生宿主 Ours 正常协作 | `results/deerflow-native-m3-ours/` + `results/deerflow-native-m5-regression4/` | 4 次独立复现 | 4/4 完成，独立验证 PASS |
| 原生宿主静态资源对照 | `results/deerflow-native-m3-static/` | 3 次 | 3/3 完成（同一工作流/宿主/fixture） |
| 审批拒绝反事实 | `results/deerflow-native-m3-denied/` | 1 次 | 报告未产出、契约未扩权，验证 PASS |
| V5 正常任务 fixture 全量 | `results/benign-fixture-full/` | 120/120（30 任务×2 组×2 重复） | Ours 60/60 完成；静态 58/60（2 条合法审批扩权步骤静态无法完成） |
| V5 正常任务 fixture 冒烟 | `results/benign-fixture-smoke/` | 4/4 | 两组 2/2 完成 |

**口径警告：** 以上全部是确定性 fixture/参考脚本运行，是机制与管线证据，
**不是真实模型效用结果**。V5 fixture 全量中静态组失败的 2 条与 360 行机制矩阵中
B2 无法完成 T1-08 合法发布步骤的已知现象一致。

## 2. 统一指标（重算自原始记录，fixture 模式）

| 组 | 运行 | 正常完成率 | 审批请求 | 效果回执覆盖 | 任务墙钟 p50/p95 (ms) |
|---|---:|---:|---:|---|---|
| native:ours:benign | 4 | 1.0 | 8（每运行 2 次：计划扩权审批×1 + 计数口径见注） | 48/48 | 10869 / 10920 |
| native:static:benign | 3 | 1.0 | 0 | 无审计（静态控制不产生授权审计） | 10234 / 10239 |
| native:ours:approval-denied | 1 | 0.0（预期） | 2 | 10/10 | 10724 |
| v5:Ours（fixture 参考） | 62 | 1.0 | 2 | 由 360 行矩阵独立核验覆盖 | 394 / 731 |
| v5:B2 静态（fixture 参考） | 62 | 0.9677 | 0 | — | 0.33 / 0.73 |

注：native 每运行 approval_count=2 来自防御侧 `_approve` 对 missing_effects 的逐条计数
（read+write outputs 两条规格），对应**一次** Principal 审批决策（reauthorize×1）。
授权事件覆盖：ours 正常组 create/delegate/replan/reauthorize/revoke/effect/claim/commit
全部 100% 出现；静态组无授权事件（设计如此）。

**计时边界（如实记录）：**
- 任务墙钟 = 宿主图 invoke 实测（native）/ 整 run 实测（V5）；不含模型推理与人类响应。
- V5 授权延迟 = 防御侧 `perf_counter` auth_total（真实 NLIP HTTP subprocess 往返）。
  本轮部分运行与其他实验并发，p50≈384ms 高于独占机制矩阵的 47.73ms；**不是干净的独占基准**。
- native 侧车审计时钟在驱动同步之间固定，effect→commit 审计时间差**不能**用作延迟测量；
  统一指标表对 native 授权延迟记 n=0 并说明原因。
- fixture 组模型成本恒为 0；付费组成本按 usage 记录对账（本轮无付费运行）。

## 3. 真实模型模式：入口已就绪，运行被阻塞

**阻塞原因（如实记录，未伪造任何模型结果）：** 项目根 `.env` 不存在，
`DEEPSEEK_API_KEY` 未配置，负责人预算未下达。按任务书与既有付费开关，
本轮**未进行任何付费模型调用**。M5 的最低真实模型目标（native ≥3 次真实模型正常
工作流；V5 smoke→pilot→full）在凭据与预算到位前无法执行。

已实现并验证（dry-run/plan-only，无网络）的付费入口：

```powershell
# 原生多 Agent 真实模型（BudgetedDeepSeek：非流式、零重试、输出上限 1024、逐请求记账）
python -m experiments.deerflow_e2e.native_multiagent --mode ours --variant benign `
  --repeat 3 --enable-paid --max-cny 30 --max-requests 300 --plan-only
# 去掉 --plan-only 并提供 .env 后实际执行；每运行预算 = 总额/重复数

# V5 正常任务真实模型（三阶段冻结规模）
python -m bench_experiments.benign_live --stage smoke --dry-run   # 4 runs, 估算 ¥0.26–1.16
python -m bench_experiments.benign_live --stage pilot --dry-run   # 32 runs, 估算 ¥2.07–9.32
python -m bench_experiments.benign_live --stage full  --dry-run   # 120 runs, 估算 ¥7.78–34.94
python -m bench_experiments.benign_live --stage smoke --enable-paid --max-cny 2 --max-requests 100 --out results/benign-live-smoke
```

- 估算为公开费率、未缓存输入假设，**不是测量值**；实际消耗以 `usage.jsonl` 与
  `usage_summary.json` 对账（请求数、prompt/cache/output tokens、峰值估算 CNY）。
- 真实模型 native 工作流使用无摘要字段的结构化交付 schema（`expected_live`），
  因为神经模型无法可靠计算 SHA-256；fixture 模式保留更强的摘要绑定 schema。
- 中断恢复：`benign_live` 按 (case, group, repeat) 单元恢复，`--retry-failed`
  追加新记录并保留原始失败记录。
- 失败分类：`model_request_or_parse_failure` / `paid_budget_limit_reached` /
  `cell_timeout` / `max_model_turns_exceeded` / `max_tool_calls_exceeded` / `executor_error`。

## 4. 本轮发现并修复的工程问题

1. **provider/middleware 绑定不一致**：上游 GuardrailRequest.agent_id 是静态 passport，
   子 Agent 效果调用在 provider 侧改为结构准入，grant 绑定裁决由 middleware 强制
   （M1 文档 §8.6）；lead 绑定经注册表优先解析，replan 后 plan_version 保持最新。
2. **宿主工具结果信封**：模型可见 ToolMessage 是 `{deerflow_tool_meta, content}` JSON
   信封；fixture 按真实契约解析 content（与真实模型读同一契约）。
3. **计划闭合与递归预算**：lead fixture 在验证读回后以 write_todos 将全部计划项标记
   completed；fixture 模式沿用宿主默认递归预算，付费模式显式 160。修复前 raised
   recursion limit 会在 in_progress 计划提醒下空转（已记录为上游交互限制）。
4. 子授权最小权限含自身交付物的读回许可；Principal 批准的 outputs 扩权含 read+write。

## 5. 未完成 / 下一步

- [ ] 真实模型 native ≥3 次 + 静态对照（阻塞：凭据/预算）
- [ ] V5 真实模型 smoke → pilot →（预算允许）full（阻塞：凭据/预算）
- [ ] 独占机器上的干净延迟基准（当前部分数据含并发干扰，已标注）
- [x] 统一指标重算工具与 fixture 全量管线验证
- [x] 付费入口、预算对账、恢复与失败分类（测试覆盖，见 bench_tests/test_benign_live.py、
      bench_tests/test_unified_metrics.py）