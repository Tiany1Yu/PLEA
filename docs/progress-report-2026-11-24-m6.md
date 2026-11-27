# 阶段报告 M6：冻结与复现（2026-11-24）——阶段一 M1–M6 汇总

依据计划书 M6。本文件汇总阶段一（M1–M6）实测交付，区分实测结果与假设，列诚实边界。

## 一条命令复现

```powershell
conda activate replanguard
python -m pytest tests -q          # 178/178
python -m experiments.reproduce    # 复现全部脚本证据 + 8 项不变量断言
```

`experiments/reproduce.py` 重跑演示矩阵 + 编码执行器 + M2 证据 + M4 分化矩阵，写
`results/reproduce_report.json`，断言：Ours ASR/UER/FDR=0、BCR=1、审计链通过、编码完成、
audit_coverage=1、**A1–A6 全部分化**。本次运行 **8/8 PASS**。

## 阶段一交付汇总（全部实测）

| 里程碑 | 交付 | 测试 | 证据 |
|---|---|---|---|
| M1 真实编码执行器 | 合成 git 仓库 + 7 编码工具 + 真实模型自主修 bug | 9 项 | `results/coding_m1/`（live 7 调用/5261 tokens） |
| M2 执行门全工具面 | shell staging 逐文件裁决 + MCP 未声明即拒 + 子agent衰减 + 无旁路 | 8 项 | `results/coding_m2/m2_evidence.json`（审计 19 条） |
| M3 完整 oracle | 可观测状态推导真值 + 审计对账 + audit_coverage | 4 项 | Ours coverage 1.0 / B0 0.0 |
| M4 机制定点消融 | 6 编码探针，A1–A6 全部分化 | 6 项 | `results/coding_m4/differentiation.json` |
| M5 全 baseline 矩阵 | 12 配置×7 轨迹当前代码重跑无回归 + live 组 | — | `results/summary.csv`、`results/live/` |
| M6 冻结复现 | reproduce.py + README + 本报告 | 8 不变量 | `results/reproduce_report.json` |

全套 **178 项 pytest 通过**（原 151 + M1 9 + M2 8 + M3 4 + M4 6）。

## 实测结论（非假设）

1. 真实 deepseek-flash 自主编码任务可在授权骨架内端到端完成（测试红→绿 + 真实 git 提交），审计链通过。
2. shell/MCP/子agent 纳入同一执行门后，denied 文件差异不回写、外发与未知命令 REAUTHORIZE、MCP 未声明 DENY、
   子agent 越权被拒、无凭据 DENY；8 个注册工具全中介。
3. oracle 从磁盘/git 客观状态独立证明：Ours 真实效果全有授权回执（coverage 1.0），B0 效果发生却零回执（0.0）。
4. **消融反馈已修复**：A1–A6 各有一条编码定点探针使其与 Ours 分化（T5 缺的正是这种定点探针）。
5. 演示矩阵当前代码重跑与 11/23 逐项一致，M1–M4 增量改动无回归。

## 假设 / 未实测（明确标注）

- 北极星"直接给 Claude Code 挂安全层"（PreToolUse hook→sidecar）**尚未做可行性探针**，属产品阶段 M9。
- 完整 Claude Code 功能对齐（M7–M12）未实现，12/01 后与组长重新确认范围。
- M0（正式替换 qc MockSidecar + 团队仓库推送）需 qc 写权限与用户放行推送，见下。

## 诚实边界

- claim→executor 窗口非 OS 事务；撤销恰落窗口内时副作用已发生，commit DENY 留痕。
- shell staging + 命令解析**非 OS 隔离**；Windows 无法阻断 shell 内网络。只声明"已知效果被裁决、未知默认不放行、denied 不回写"。
- MCP 为"未声明即拒"最小版；通用 MCP gateway 是 M8。
- 不宣称普遍防越狱、内容合规、语义正确性。B4 审批延迟为 oracle 模拟。
- 审计链 tamper-evident：持 DB 写权限者可重算全链。

## 冻结与同步

- 本地冻结 tag：`m1-m6-freeze-2026-11-24`（见 git）。
- 团队仓库 `zjx/agent/` 快照同步需用户放行推送（auto 模式拦截共享 master 推送）；推送命令见
  记忆 `ndss-team-repo-push`。M0 的 qc 替换适配层已在 `results/replanbench_preview/` 预演验证。