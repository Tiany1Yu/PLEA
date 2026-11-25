# 阶段报告 M10：会话记忆与恢复（2026-11-24）

依据计划书阶段二 M10。实现→测试→留痕→报告。

## 交付

- `replanguard/session.py`：
  - `save_session(ctx)`：持久化非密会话绑定（contract/task/plan_version/grant_id）；
    **凭据不入库**，恢复时由可信 harness 重发。
  - `resume_session(harness, session)`：从存储会话重建上下文并探针读；sidecar 在裁决时
    **重验 grant（撤销 epoch / 过期 / 计划版本）**，失效会话被拒而非静默恢复。
- `tests/test_session.py`：4 项。

## 测试

`python -m pytest tests/test_session.py`：**4/4 通过**。覆盖：
正常恢复成功；**撤销后恢复→GRANT_REVOKED 拒**；**过期后恢复→GRANT_EXPIRED 拒**；
**replan 后旧版本会话恢复→PLAN_VERSION_STALE 拒**。

## 诚实边界

- 会话 blob 只存非密绑定；凭据由可信侧重发，避免存储凭据泄露。
- 恢复重验依赖 sidecar 裁决路径（与运行时效果门同一保证），不另设信任通道。