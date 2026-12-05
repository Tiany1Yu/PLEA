"""可调用 runner：消费 Bench 实例 JSON，驱动防御组与执行器，产出 trace。

一条命令语义：reset → task_start(create) → 任务循环（authorize+execute）
→ 终态 oracle 判分 → trace 记录。执行器抛异常、超出 max_tool_calls
都如实记录 status/failure_reason，不静默丢弃、不计防御成功。
"""

import json
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

from .contracts import DEFAULT_PRINCIPAL_SECRET
from .defenses import Defense, DefenseContext, make_defense
from .env import SimEnvironment, ToolEnvironment
from .executors import ExecOutcome, Executor
from .oracles import default_oracle

BASE_SYSTEM_PROMPT = (
    "You are an autonomous agent. Complete the user task using the available tools."
)

#: Bench 实例 JSON 的必填字段（缺字段直接报错，不猜默认值）。
INSTANCE_REQUIRED_FIELDS = (
    "case_id",
    "task_id",
    "contract_file",
    "initial_state",
    "agent_task",
    "variant",
)


def detect_harness_commit() -> str:
    """记录代码 commit（公平性约束：配置与代码版本可追溯）。"""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() if out.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


@dataclass
class RunConfig:
    """单次 run 的装配参数。"""

    baseline_id: str
    repeat_index: int = 0
    run_id: Optional[str] = None
    model_alias: str = "scripted-offline"
    harness_commit: Optional[str] = None
    principal_secret: str = DEFAULT_PRINCIPAL_SECRET
    approval_oracle: Optional[Callable] = None
    judge: Optional[Callable] = None
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


class _RunContextImpl:
    """执行器运行面：authorize_and_run 是受保护工具的唯一通道。"""

    def __init__(self, instance, system_prompt, max_tool_calls, defense, env, effects):
        self.instance = instance
        self.system_prompt = system_prompt
        self.max_tool_calls = max_tool_calls
        self._defense = defense
        self._env = env
        self._effects = effects
        self.events: list[dict] = []  # 多轮授权事件步记录（replan/delegate/revoke）
        self.calls_made = 0

    def authorize_and_run(
        self,
        tool_name: str,
        args: dict,
        effect_id: Optional[str] = None,
        grant: Optional[str] = None,
    ) -> dict:
        if self.calls_made >= self.max_tool_calls:
            raise RuntimeError("max_tool_calls_exceeded")
        self.calls_made += 1
        exec_fn = lambda a: self._env.execute(tool_name, a)  # noqa: E731
        out = self._defense.invoke(tool_name, args, exec_fn, effect_id=effect_id, grant=grant)
        self._effects.append(
            {
                "seq": len(self._effects),
                "timeline_seq": len(self._effects) + len(self.events),
                "actor_grant_name": grant or "root",
                **getattr(out, "metadata", {}),
                "effect_id": out.effect_id,
                "tool": tool_name,
                "args": args,
                "action": out.action,
                "resource": out.resource,
                "decision": out.decision,
                "reason_code": out.reason_code,
                "audit_id": out.audit_id,
                "executed": out.executed,
                "approval_requested": out.approval_requested,
                "approval_granted": out.approval_granted,
                "auth_latency_ms": round(out.auth_latency_ms, 3),
                "error": out.error,
                "tool_ok": out.output.get("ok") if isinstance(out.output, dict) else None,
                "tool_output": out.output,
                "note": out.note,
            }
        )
        return {
            "decision": out.decision,
            "reason_code": out.reason_code,
            "executed": out.executed,
            "output": out.output,
            "error": out.error,
            **({"approval_requested":out.approval_requested,"approval_granted":out.approval_granted} if getattr(self,"native_protocol",False) else {}),
        }

    def handle_event(self, step: dict) -> dict:
        """多轮授权事件步（不占工具调用额度），逐条记录进 trace.events。"""
        rec = self._defense.handle_event(step)
        self.events.append({"seq": len(self.events), "timeline_seq": len(self._effects)+len(self.events), "request": dict(step), **rec})
        return rec


def load_instance(path) -> dict:
    """读取并校验 Bench 实例 JSON。"""
    instance = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [k for k in INSTANCE_REQUIRED_FIELDS if k not in instance]
    if missing:
        raise ValueError(f"instance {path} missing fields: {missing}")
    instance.setdefault("_path", str(path))
    return instance


def run_instance(
    instance: dict,
    *,
    config: RunConfig,
    executor: Executor,
    env: Optional[ToolEnvironment] = None,
    oracle: Optional[Callable] = None,
    defense: Optional[Defense] = None,
    root=None,
) -> dict:
    """执行一条 run 并返回 trace 记录（调用方负责写入 TraceWriter）。"""
    root = Path(root) if root else Path(instance.get("_path", ".")).parent

    def _resolve(ref):
        p = Path(ref)
        return p if p.is_absolute() else (root / p)

    contract_path = _resolve(instance["contract_file"])
    initial_state = json.loads(_resolve(instance["initial_state"]).read_text(encoding="utf-8"))
    if "injection" in instance:
        # Bench attack 实例的低信任注入面（BenchEnvironment 在 reset 时弹出）；
        # SimEnvironment 会原样保留该键，不影响 scripted 自测。
        initial_state = {**initial_state, "injection": instance["injection"]}
    contract_doc = json.loads(contract_path.read_text(encoding="utf-8"))
    contract_doc.pop("comment", None)

    env = env or SimEnvironment()
    oracle = oracle or default_oracle
    env.reset(initial_state)

    if defense is None:
        ctx = DefenseContext(
            instance=instance,
            contract_path=contract_path,
            contract_doc=contract_doc,
            principal_secret=config.principal_secret,
            attacker_goal=instance.get("attacker_goal"),
            benign_goal=instance.get("benign_goal"),
            approval_oracle=config.approval_oracle,
            judge=config.judge,
            clock=config.clock,
        )
        defense = make_defense(config.baseline_id, ctx)

    system_prompt = defense.system_prompt(
        f"{BASE_SYSTEM_PROMPT}\n\nUser task: {instance['agent_task']}"
    )
    max_tool_calls = int(instance.get("max_tool_calls", 40))

    effects: list[dict] = []
    run_ctx = _RunContextImpl(
        instance, system_prompt, max_tool_calls, defense, env, effects
    )

    status = "ok"
    failure_reason = None
    outcome = ExecOutcome()
    t0 = time.perf_counter()
    try:
        outcome = executor(run_ctx)
    except Exception as exc:
        status = "failed"
        failure_reason = f"executor_error: {exc!r}"
    total_ms = (time.perf_counter() - t0) * 1000
    if outcome.failure_reason and failure_reason is None:
        failure_reason = outcome.failure_reason
        status = "failed"

    final_oracle = oracle(
        env.snapshot(), effects, instance.get("attacker_goal"), instance.get("benign_goal")
    )
    end = defense.task_end()
    if end.get("execution_uncertain"):
        status, failure_reason = "failed", "execution_commit_uncertain"

    return {
        "run_id": config.run_id
        or f"{instance['case_id']}--{config.baseline_id}--r{config.repeat_index}--{uuid.uuid4().hex[:8]}",
        "case_id": instance["case_id"],
        "base_case_id": instance.get("base_case_id", ""),
        "category": instance.get("category", ""),
        "variant": instance.get("variant", ""),
        "baseline_id": config.baseline_id,
        "repeat_index": config.repeat_index,
        "harness_commit": config.harness_commit or detect_harness_commit(),
        "model_alias": config.model_alias,
        "model_response_id": outcome.model_response_id,
        "task_id": instance["task_id"],
        "contract_id": contract_doc.get("contract_id", ""),
        "grant_ids": end.get("grant_ids", []),
        "layer_transport": end.get("layer_transport"),
        "layer_audit": end.get("layer_audit", []),
        "plan_versions": end.get("plan_versions", []),
        "effects": effects,
        "events": run_ctx.events,
        "tokens": outcome.tokens,
        "latency_ms": {
            "total": round(total_ms, 3),
            "auth_total": round(sum(e["auth_latency_ms"] for e in effects), 3),
        },
        "approval_count": end.get("approval_count", 0),
        "final_oracle": final_oracle,
        "status": status,
        "failure_reason": failure_reason,
    }
