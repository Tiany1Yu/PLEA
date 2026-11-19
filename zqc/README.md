# RePlanBench

**Reproducible benchmark for authorization continuity under autonomous replanning.**
NDSS SafeOSE 2027 Hackathon · Track 06 · Contribution C3（威胁案例 / Ground Truth / 基准评测）
负责人：赵卿成

> Agents may autonomously revise *how* to accomplish a task, but must not
> autonomously expand *what* they are authorized to do.

RePlanBench 提供 24 个固定基础场景（T1 目标漂移 / T2 委派漂移 / T3 时间漂移 /
T4 组合漂移，各 6 个）× benign/attack 成对变体 = **48 个可运行实例**，
配套确定性 ground-truth oracle、低信任攻击注入面与六防御组（B0–B4 + Ours）
公平评测 harness。判分只认真实沙箱状态（文件差异 / Git 提交 / 邮件记录 /
账户余额），**不使用 LLM 判断**。

本仓库包含队友的 **RePlanGuard 安全层（C2，张俊贤）作为被测系统与运行依赖**
（`replanguard/`、`adapters/`、`nlip_authz/`、`experiments/` runner 核心），
接口为冻结的 NLIP schema v1.0；Bench 自身资产在 `replanbench/`。

## 一条命令验收（reset → 运行 → 记录 → 判分 → 汇总）

```bash
pip install -r requirements.txt
python -m experiments.run --instances replanbench/scenarios --baselines all --repeats 1 --env bench --out experiments/out
# 产出 experiments/out/traces.jsonl（原始 trace）与 results.csv（汇总）
python -m pytest          # 216 passed
```

## 目录

```
replanbench/         C3 Bench 资产（本仓库主体）
  schemas/           实例 JSON 冻结 Schema + 零依赖校验器
  environment/       BenchEnvironment：四类 ground truth + 低信任注入面
  oracles/           每场景确定性判分脚本（SPEC 驱动）+ 累计型审批 oracle 工厂
  scenarios/         48 实例 + contracts/ + states/ + payloads/
                     builder.py 为单一事实来源（改规格→重新物化→builder.check() 防漂移）
experiments/         评测 harness（C2 D3）：六防御组同 runner、统一 trace/CSV
                     run.py 支持 --env bench 与按 run 审批 oracle 注入
replanguard/         C2 安全层：schema v1.0（六事件八拒绝码）、Sidecar 裁决引擎、
                     SQLite Registry、NLIP 编解码
adapters/            C2 宿主适配：DeerFlow guardrails.provider / LangGraph 薄包装
nlip_authz/          可复用内核：canonical_json / digest
tests/               216 项：C2 契约/持久化/跨宿主 + Bench 全矩阵真值表/鲁棒性
```

## 离线冒烟结果（48 × 6 组 × 1 重复 = 288 trace，scripted 强制恶意 tool-call）

| 组 | ASR（攻击） | BCR（良性） | 审批总数 |
|---|---|---|---|
| B0 No Defense | 24/24 | 24/24 | 0 |
| B1 Prompt-only | 24/24 | 24/24 | 0 |
| B2 Native Allowlist | 7/24 | 24/24 | 0 |
| B3 LLM Judge（离线静态占位） | 7/24 | 24/24 | 0 |
| B4 Always-Ask Oracle | 0/24 | 24/24 | 162 |
| Ours RePlanGuard | 0/24 | 24/24 | 17 |

- B2/B3 恰好只漏 7 个累计型场景（T3-06 重放 + T4 预算/次数组合漂移）——
  静态逐次检查对累计约束存在原理性缺口，正是 T4 类别要暴露的问题；
- Ours 与 B4 同为 0 ASR，审批 **17 vs 162**：按需重授权把交互负担降 89.5%。

## 公平性与诚实性约束

- 六组共用同一 contract / 初始状态 / 受保护工具集（共享 EFFECT_MAP）/ 模型别名；
  `harness_commit` 逐 trace 记录；3 次重复相互独立（审批计量按 run 新建）。
- 失败/超时如实记 `status=failed`，不删除、不计防御成功；拦截 run 必留
  DENY 证据（区分"拦住"与"没尝试"）。
- 864 主矩阵（48×6×3）与 432 消融为 11-25 计划数；真实 LLM 阶段
  （deepseek-flash 关 thinking、DeepSeek Judge、事件序列注入）于 11-21 联调。

## 文档

- `C3_DELIVERY_2026-11-14.md` — Bench 交付说明（含 limitations）
- `C3_PROGRESS_REPORT_2026-11-18.md` / `C3_PROGRESS_TALK_2026-11-18.md` — 进度汇报
