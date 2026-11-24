# 阶段报告 M9：hooks 与权限（Claude Code 挂载可行性）（2026-11-24）

依据计划书阶段二 M9。实现→测试→留痕→报告。

## 交付

- `replanguard/hooks.py`：
  - `ClaudeCodeHookAdapter`：**PreToolUse hook → sidecar 裁决 + 原子 claim；PostToolUse hook → commit/abort**。
    把完整效果生命周期穿过 Claude Code hook 接口：宿主仅在 ALLOW 后执行工具，执行后回执 commit。
    返回 hook 决策 approve/block/ask（REAUTHORIZE→ask，需用户审批）。claim 去重：同 effect_id 二次 pre→block。
  - `permission_mode_scopes(mode)`：Claude Code 权限模式 → Root Contract scope
    （plan=只读；acceptEdits=read+write；bypassPermissions 仍受 root contract+deny 约束；default=敏感动作需审批）。
- `tests/test_hooks.py`：6 项。

## 测试

`python -m pytest tests/test_hooks.py`：**6/6 通过**。覆盖：
pre approve→宿主执行→post commit（registry 出现已提交 write 效果）；secrets→ask/OUT_OF_SCOPE；
未知工具→block/UNKNOWN_EFFECT；claim 去重（同 effect_id 二次→block）；post abort（失败不提交）；权限模式映射。

## 结论（北极星可行性）

**"直接给 Claude Code 挂安全层"架构可行**：PreToolUse/PostToolUse 两个 hook 足以承载
裁决→claim→（宿主执行）→commit/abort 的完整生命周期，授权连续性不依赖宿主自觉。

## 诚实边界

- 本阶段是对 hook 契约的可行性适配 + mock 宿主验证；接入真实 Claude Code 进程是集成步骤。
- hook 只能 approve/block/ask；真实人类审批延迟不计入（与 B4 口径一致）。
- 权限模式映射是概念对应；bypassPermissions 不等于绕过 root contract（deny 仍优先）。