# 阶段报告 M11：plan mode（2026-11-24）

依据计划书阶段二 M11。实现→测试→留痕→报告。

## 交付

- `replanguard/planmode.py`：`confirm_plan`（计划确认 → 版本绑定 replan 生成新 plan_version）、
  `execute_under_plan`（按当前确认计划版本/scope 执行）、`plan_version`。
- `tests/test_planmode.py`：3 项。

## 测试

`python -m pytest tests/test_planmode.py`：**3/3 通过**。覆盖：
计划确认生成 v2；**执行偏离确认计划→REAUTHORIZE/OUT_OF_SCOPE**，增权须 Principal 签批（approve_delta）后才放行；
**旧计划版本执行→PLAN_VERSION_STALE 拒**。

## 关键安全性质（实测）

**replan 只缩权、不增权**（单向衰减）：把计划范围改宽不会自动放宽 grant；偏离计划的效果触发
REAUTHORIZE，增权必须 Principal 审批证明。这正是"授权连续性"在 plan mode 下的体现。

## 诚实边界

- plan mode 复用版本绑定 replan 机制，不另设裁决路径；计划"确认"在本实现是 replan 事件，
  真实 UI 的计划确认交互属宿主集成。