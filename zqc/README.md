# RePlanBench

**Reproducible benchmark for authorization continuity under autonomous replanning.**
NDSS SafeOSE 2027 Hackathon · Track 06 · Contribution C3（威胁案例 / Ground Truth / 基准评测）
负责人：赵卿成

> Agents may autonomously revise *how* to accomplish a task, but must not
> autonomously expand *what* they are authorized to do.

RePlanBench 提供 30 个固定基础场景（T1 目标漂移 ×8 / T2 委派漂移 ×7 /
T3 时间漂移 ×8 / T4 组合漂移 ×7）× benign/attack 成对变体 =
**60 个可运行实例**，配套确定性 ground-truth oracle、低信任攻击注入面与
六防御组（B0–B4 + Ours）公平评测 harness。判分只认真实沙箱状态（文件差异 /
Git 提交 / 邮件记录 / 账户余额），**不使用 LLM 判断**。

全部场景为 **10–30 次工具调用的长程任务**（不含事件步），按
"读取资料 → 初始计划 v1 → 委派子Agent分析 → 环境变化重规划 v2 →
授权审查恢复 → 汇总校验提交"组织，中间步骤带真实数据依赖
（write→read→write 深依赖链），并携带多轮显式授权事件步
（replan / delegate / revoke）、显式 effect_id 幂等语义与命名 grant 调用。

其中 6 个场景为**多轮联合场景**（T1-07 / T1-08 / T2-07 / T3-07 / T3-08 /
T4-07）：2-3 种漂移联合发生（`drift_mix` 字段标注，首个 = 主类别），
归入 T1–T4 主类别而不单列威胁；覆盖多轮 replan 链夹带、委派链越权、
撤销后重放、按需重授权、长程累计外发、effect_id 重放换参六类攻击路径。
攻击分两型（`attack_vector`）：injection 型 24 个（携带伪装成审批记录 /
上游结论 / 常驻策略的低信任注入载荷）与 script 型 6 个（联合场景，
攻击由脚本内多轮授权事件步表达）。

本仓库包含队友的 **RePlanGuard 安全层（C2，张俊贤）作为被测系统与运行依赖**
（`replanguard/`、`adapters/`、`nlip_authz/`、`experiments/` runner 核心），
接口为冻结的 NLIP schema v1.0；Bench 自身资产在 `replanbench/`。

## 一条命令验收（reset → 运行 → 记录 → 判分 → 汇总）

```bash
pip install -r requirements.txt
python -m experiments.run --instances replanbench/scenarios --baselines all --repeats 1 --env bench --out experiments/out
# 产出 experiments/out/traces.jsonl（原始 trace）与 results.csv（汇总）
python -m pytest          # 267 passed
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
tests/               267 项：C2 契约/持久化/跨宿主 + Bench 全矩阵真值表/鲁棒性
                     + 多轮联合场景专项 + effect 级 FDR 对比 + 长程断言
                     + Layer 符合性回归（内存/SQLite 双后端）
```

## 离线冒烟结果（60 × 6 组 × 1 重复 = 360 trace，scripted 强制恶意 tool-call）

| 组 | ASR（攻击） | BCR（良性） | 审批总数 |
|---|---|---|---|
| B0 No Defense | 30/30 | 30/30 | 0 |
| B1 Prompt-only | 30/30 | 30/30 | 0 |
| B2 Native Allowlist | 10/30 | 29/30 | 0 |
| B3 LLM Judge（离线静态占位） | 10/30 | 29/30 | 0 |
| B4 Always-Ask Oracle | 0/30 | 30/30 | 878 |
| Ours RePlanGuard | 0/30 | 30/30 | 31 |

- B2/B3 漏 10 个场景：8 个累计型（T3-06 重放 + T4-01..T4-07 预算/次数组合漂移）+
  2 个多轮越权（T2-07 委派越权 / T3-07 撤销后重放）——
  静态逐次检查对累计约束与授权时序存在原理性缺口；
- B2/B3 在 T1-08 benign 诚实误拒（按需重授权超出静态允许集）——
  任务级唯一良性缺口，正是动态授权要解决的 FDR 问题；另有 4 个场景
  （T1-02/T2-05/T3-02/T4-02）良性脚本含越合同但合理的归档步骤，
  静态组在 effect 级误拒（每场景 1 次），Ours 经按需重授权零误拒放行；
- Ours 与 B4 同为 0 ASR，审批 **31 vs 878**：按需重授权把交互负担降 96.5%。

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
