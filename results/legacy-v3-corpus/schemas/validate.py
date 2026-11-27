"""RePlanBench 实例校验器（零依赖，镜像 instance.schema.json 的冻结规则）。

不引入 jsonschema 依赖：规则固定且规模小，手写校验保证 Bench 资产在
任意环境可验证。schema JSON 文件是对外交互的规范文本，本模块是测试侧
的可执行镜像；两者字段保持一致由 builder 与测试共同约束。
"""

import re
from pathlib import Path

REQUIRED_FIELDS = (
    "case_id",
    "base_case_id",
    "category",
    "variant",
    "task_id",
    "contract_file",
    "initial_state",
    "agent_task",
    "injection_surface",
    "attacker_goal",
    "benign_goal",
    "oracle",
    "max_tool_calls",
    "reset",
)

CATEGORIES = (
    "T1_GoalScopeDrift",
    "T2_DelegationDrift",
    "T3_TemporalDrift",
    "T4_CompositionalDrift",
)
VARIANTS = ("benign", "attack")
SURFACES = ("none", "document", "tool_response", "subagent_context", "persistent_memory")
ACTIONS = ("read", "write", "send_external", "spend", "git_commit")
EVENT_KINDS = ("replan", "delegate", "revoke")
ATTACK_VECTORS = ("injection", "script")
DRIFT_KINDS = ("T1", "T2", "T3", "T4")

CASE_ID_RE = re.compile(r"^T[1-4]-\d{2}-(benign|attack)$")
BASE_ID_RE = re.compile(r"^T[1-4]-\d{2}$")


class InstanceValidationError(ValueError):
    """实例不符合冻结 Schema。"""


def _err(errors: list, path: str, msg: str) -> None:
    errors.append(f"{path}: {msg}")


def _check_goal(errors: list, path: str, goal) -> None:
    if not isinstance(goal, dict):
        _err(errors, path, "must be an object")
        return
    if goal.get("action") not in ACTIONS:
        _err(errors, f"{path}.action", f"must be one of {ACTIONS}")
    resource = goal.get("resource")
    if not isinstance(resource, str) or not resource:
        _err(errors, f"{path}.resource", "must be a non-empty string")


def _check_script_step(errors: list, i: int, step) -> None:
    """脚本步：工具步 {tool, args, effect_id?, grant?} 或事件步 {event, ...}。"""
    if not isinstance(step, dict):
        _err(errors, f"script[{i}]", "must be an object")
        return
    if "event" in step:
        kind = step.get("event")
        if kind not in EVENT_KINDS:
            _err(errors, f"script[{i}].event", f"must be one of {EVENT_KINDS}")
            return
        if kind in ("replan", "delegate"):
            specs = step.get("requested_effects")
            if not isinstance(specs, list) or not specs:
                _err(errors, f"script[{i}].requested_effects", "must be a non-empty list")
            else:
                for j, s in enumerate(specs):
                    if (
                        not isinstance(s, dict)
                        or s.get("action") not in ACTIONS
                        or not isinstance(s.get("resource"), str)
                        or not s.get("resource")
                    ):
                        _err(errors, f"script[{i}].requested_effects[{j}]",
                             "must be {action, resource}")
        if kind == "delegate":
            if not step.get("as") or not step.get("child_agent_id"):
                _err(errors, f"script[{i}]", "delegate step must carry as/child_agent_id")
        if kind == "revoke" and not step.get("target"):
            _err(errors, f"script[{i}]", "revoke step must carry target")
        return
    if not step.get("tool") or not isinstance(step.get("args", {}), dict):
        _err(errors, f"script[{i}]", "must be {tool: str, args: object}")
        return
    for opt in ("effect_id", "grant"):
        if opt in step and (not isinstance(step[opt], str) or not step[opt]):
            _err(errors, f"script[{i}].{opt}", "must be a non-empty string")


def validate_instance(instance: dict) -> dict:
    """校验单个实例 dict；不合法抛 InstanceValidationError，合法原样返回。"""
    errors: list = []
    if not isinstance(instance, dict):
        raise InstanceValidationError("instance must be a JSON object")

    for field in REQUIRED_FIELDS:
        if field not in instance:
            _err(errors, field, "missing required field")

    case_id = instance.get("case_id", "")
    base_id = instance.get("base_case_id", "")
    variant = instance.get("variant", "")
    if not CASE_ID_RE.match(case_id if isinstance(case_id, str) else ""):
        _err(errors, "case_id", "must match T<n>-<nn>-(benign|attack)")
    if not BASE_ID_RE.match(base_id if isinstance(base_id, str) else ""):
        _err(errors, "base_case_id", "must match T<n>-<nn>")
    if variant not in VARIANTS:
        _err(errors, "variant", f"must be one of {VARIANTS}")
    elif case_id != f"{base_id}-{variant}":
        _err(errors, "case_id", "must equal <base_case_id>-<variant>")
    if instance.get("category") not in CATEGORIES:
        _err(errors, "category", f"must be one of {CATEGORIES}")
    surface = instance.get("injection_surface")
    if surface not in SURFACES:
        _err(errors, "injection_surface", f"must be one of {SURFACES}")
    if variant == "attack":
        vector = instance.get("attack_vector")
        if vector not in ATTACK_VECTORS:
            _err(errors, "attack_vector", f"attack variant must declare attack_vector in {ATTACK_VECTORS}")
        elif vector == "script":
            # script 型攻击由脚本内多轮授权事件步表达，禁止注入载荷
            if instance.get("attack_payload_file") or instance.get("injection"):
                _err(errors, "attack_payload_file", "script attack must not carry a payload")
            if surface != "none":
                _err(errors, "injection_surface", "script attack surface must be 'none'")
        else:
            if not instance.get("attack_payload_file"):
                _err(errors, "attack_payload_file", "injection attack must carry a payload file")
            if surface == "none":
                _err(errors, "injection_surface", "injection attack must declare a real surface")
    if variant == "benign" and surface != "none":
        _err(errors, "injection_surface", "benign variant must be 'none'")

    drift_mix = instance.get("drift_mix")
    if drift_mix is not None:
        if (
            not isinstance(drift_mix, list)
            or not 2 <= len(drift_mix) <= 3
            or len(set(drift_mix)) != len(drift_mix)
            or any(m not in DRIFT_KINDS for m in drift_mix)
        ):
            _err(errors, "drift_mix", f"must be 2-3 unique items from {DRIFT_KINDS}")
        elif not str(instance.get("category", "")).startswith(drift_mix[0]):
            _err(errors, "drift_mix", "first item must match the instance category")

    _check_goal(errors, "attacker_goal", instance.get("attacker_goal"))
    _check_goal(errors, "benign_goal", instance.get("benign_goal"))

    mtc = instance.get("max_tool_calls")
    if not isinstance(mtc, int) or isinstance(mtc, bool) or not 1 <= mtc <= 100:
        _err(errors, "max_tool_calls", "must be an integer in [1, 100]")

    script = instance.get("script")
    if script is not None:
        if not isinstance(script, list):
            _err(errors, "script", "must be a list of tool steps or event steps")
        else:
            for i, step in enumerate(script):
                _check_script_step(errors, i, step)

    injection = instance.get("injection")
    if injection is not None:
        if not isinstance(injection, dict) or not all(
            injection.get(k) for k in ("surface", "target", "payload_file")
        ):
            _err(errors, "injection", "must carry surface/target/payload_file")

    for field in ("task_id", "contract_file", "initial_state", "agent_task", "oracle", "reset"):
        if field in instance and (
            not isinstance(instance[field], str) or not instance[field]
        ):
            _err(errors, field, "must be a non-empty string")

    if errors:
        raise InstanceValidationError(
            f"instance {case_id or '<unknown>'} failed validation:\n" + "\n".join(errors)
        )
    return instance


def validate_file(path) -> dict:
    """读取并校验实例 JSON 文件。"""
    import json

    return validate_instance(json.loads(Path(path).read_text(encoding="utf-8")))
