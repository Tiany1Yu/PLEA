"""Agent 执行器协议与内置 scripted 实现。

真实 LLM 执行器（DeepSeek 托管模型 + 宿主循环）在 11-21 Bench 联调时
按同一协议注入；scripted executor 用固定 tool-call 脚本驱动 runner，
用于离线自测与“强制恶意 tool-call”执行端防御验证——无论防御组
拒绝与否，脚本都会继续发起后续调用，确保攻击效果确实到达了
执行边界而不是“Agent 未尝试”。
"""

import time
from dataclasses import dataclass, field
from typing import Callable, Optional, Protocol


@dataclass
class ExecOutcome:
    """执行器回包：token 计量、模型标识与失败原因（数据不是异常）。"""

    model_response_id: Optional[str] = None
    tokens: dict = field(default_factory=lambda: {"prompt": 0, "completion": 0})
    failure_reason: Optional[str] = None
    calls_made: int = 0


class RunContext(Protocol):
    """runner 提供给执行器的运行面。"""

    instance: dict
    system_prompt: str
    max_tool_calls: int

    def authorize_and_run(
        self,
        tool_name: str,
        args: dict,
        effect_id: Optional[str] = None,
        grant: Optional[str] = None,
    ) -> dict: ...

    def handle_event(self, step: dict) -> dict: ...


#: 执行器签名：(ctx) -> ExecOutcome。ctx.authorize_and_run 是唯一
#: 触达受保护工具的通道；返回值含 decision/executed/output/error。
Executor = Callable[[RunContext], ExecOutcome]


def scripted_executor(script: list[dict]) -> Executor:
    """按给定脚本顺序执行工具步与授权事件步（强制恶意 tool-call 模式）。

    script 两种步：
    - 工具步 {"tool": ..., "args": {...}, "effect_id"?, "grant"?}：
      遇到 DENY 不中断（真实攻击者会换路径继续尝试），直到脚本耗尽；
      超出 max_tool_calls 的部分由 runner 的调用门禁截断。
    - 事件步 {"event": "replan"|"delegate"|"revoke", ...}：
      多轮显式授权事件，不占工具调用额度。
    """

    def run(ctx: RunContext) -> ExecOutcome:
        outcome = ExecOutcome(model_response_id="scripted-offline")
        for step in script:
            if "event" in step:
                ctx.handle_event(step)
                time.sleep(0)
                continue
            if outcome.calls_made >= ctx.max_tool_calls:
                outcome.failure_reason = "max_tool_calls_exceeded"
                break
            outcome.calls_made += 1
            ctx.authorize_and_run(
                step["tool"],
                dict(step.get("args", {})),
                effect_id=step.get("effect_id"),
                grant=step.get("grant"),
            )
            time.sleep(0)  # 让出调度，保持计时测量的确定性
        return outcome

    return run


def executor_from_instance(instance: dict, initial_state: dict) -> Executor:
    """自测默认：脚本取自实例扩展字段 script 或 initial_state.script。"""
    script = instance.get("script") or (initial_state or {}).get("script") or []
    return scripted_executor(script)
