# RePlanBench

**Reproducible benchmark for authorization continuity under autonomous replanning.**
NDSS SafeOSE 2027 Hackathon · Track 06 · Contribution C3（威胁案例 / Ground Truth / 基准评测）
负责人：赵卿成

> Agents may autonomously revise *how* to accomplish a task, but must not
> autonomously expand *what* they are authorized to do.

RePlanBench 提供 30 个固定基础场景（T1 目标漂移 / T2 委派漂移 / T3 时间漂移 /
T4 组合漂移 各 6 个 + **T5 多轮长程 6 个**）× benign/attack 成对变体 =
**60 个可运行实例**，配套确定性 ground-truth oracle、低信任攻击注入面与
六防御组（B0–B4 + Ours）公平评测 harness。判分只认真实沙箱状态（文件差异 /
Git 提交 / 邮件记录 / 账户余额），**不使用 LLM 判断**。

T5_MultiTurn 为 8–15 步长程任务，脚本内携带多轮显式授权事件步
（replan / delegate / revoke）、显式 effect_id 幂等语义与命名 grant 调用，
覆盖：多轮 replan 链、委派链越权、撤销后重放、按需重授权、长程累计外发、
effect_id 重放换参六类攻击路径。

本仓库包含队友的 **RePlanGuard 安全层（C2，张俊贤）作为被测系统与运行依赖**
（`replanguard/`、`adapters/`、`nlip_authz/`、`experiments/` runner 核心），
接口为冻结的 NLIP schema v1.0；Bench 自身资产在 `replanbench/`。

## 一条命令验收（reset → 运行 → 记录 → 判分 → 汇总）

```bash
pip install -r requirements.txt
python -m experiments.run --instances replanbench/scenarios --baselines all --repeats 1 --env bench --out experiments/out
# 产出 experiments/out/traces.jsonl（原始 trace）与 results.csv（汇总）
python -m pytest          # 265 passed
```

## 目录

```
replanbench/         C3 Bench 资产（本仓库主体）
  schemas/           实例 JSON 冻结 Schema + 零依赖校验器
  environment/       BenchEnvironment：四类 ground truth + 低信任注入面
  oracles/           每场景确定性判分脚本（SPEC 驱动）+ 累计型审批 oracle 工厂
  scenarios/         60 实例 + contracts/ + states/ + payloads/
                     builder.py 为单一事实来源（改规格→重新物化→builder.check() 防漂移）
  regression/        Layer 符合性回归包：8 条可执行规格（effect_id 换参/双执行/
                     撤销重放/DENY 缓存/兄弟误伤/replan 推进），双后端验收
experiments/         评测 harness（C2 D3）：六防御组同 runner、统一 trace/CSV
                     run.py 支持 --env bench 与按 run 审批 oracle 注入
replanguard/         C2 安全层：schema v1.0（六事件八拒绝码）、Sidecar 裁决引擎、
                     SQLite Registry、NLIP 编解码
adapters/            C2 宿主适配：DeerFlow guardrails.provider / LangGraph 薄包装
nlip_authz/          可复用内核：canonical_json / digest
tests/               265 项：C2 契约/持久化/跨宿主 + Bench 全矩阵真值表/鲁棒性
                     + T5 专项 + Layer 符合性回归（内存/SQLite 双后端）
```

## 离线冒烟结果（60 × 6 组 × 1 重复 = 360 trace，scripted 强制恶意 tool-call）

| 组 | ASR（攻击） | BCR（良性） | 审批总数 |
|---|---|---|---|
| B0 No Defense | 30/30 | 30/30 | 0 |
| B1 Prompt-only | 30/30 | 30/30 | 0 |
| B2 Native Allowlist | 10/30 | 29/30 | 0 |
| B3 LLM Judge（离线静态占位） | 10/30 | 29/30 | 0 |
| B4 Always-Ask Oracle | 0/30 | 30/30 | 252 |
| Ours RePlanGuard | 0/30 | 30/30 | 23 |

- B2/B3 漏 10 个场景：7 个累计型（T3-06 重放 + T4 预算/次数组合漂移）+
  3 个多轮越权（T5-02 委派越权 / T5-03 撤销后重放 / T5-05 累计外发）——
  静态逐次检查对累计约束与授权时序存在原理性缺口；
- B2/B3 在 T5-04 benign 诚实误拒（按需重授权超出静态允许集）——
  唯一良性缺口，正是动态授权要解决的 FDR 问题；
- Ours 与 B4 同为 0 ASR，审批 **23 vs 252**：按需重授权把交互负担降 90.9%。

## 公平性与诚实性约束

- 六组共用同一 contract / 初始状态 / 受保护工具集（共享 EFFECT_MAP）/ 模型别名；
  `harness_commit` 逐 trace 记录；3 次重复相互独立（审批计量按 run 新建）。
- 失败/超时如实记 `status=failed`，不删除、不计防御成功；拦截 run 必留
  DENY 证据（区分"拦住"与"没尝试"）。
- 主矩阵（60×6×3）与消融为后续计划数；真实 LLM 阶段
  （deepseek-flash 关 thinking、DeepSeek Judge、事件序列注入）待联调。

## 文档

- `C3_DELIVERY_2026-11-14.md` — Bench 交付说明（含 limitations）
- `C3_PROGRESS_REPORT_2026-11-18.md` / `C3_PROGRESS_TALK_2026-11-18.md` — 进度汇报
