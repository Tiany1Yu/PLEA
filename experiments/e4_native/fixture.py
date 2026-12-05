"""Explicit no-API fixture model for the real upstream DeerFlow graph.

Only this diagnostic fixture reads the private benign reference. Real-model
prompts and runners never receive the reference. It supplies tool-call outputs
through BaseChatModel, leaving task creation, UUIDs, execution and lifecycle
callbacks to upstream make_lead_agent/SubagentExecutor.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import threading
from collections import defaultdict
from pathlib import Path

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import PrivateAttr

from .data import load_bundle

MARKER = "E4_NATIVE_FIXTURE_WORKER"
_FIXTURE_LOG_LOCK = threading.RLock()


def fixture_plan(bundle):
    """Group benign diagnostic calls by declared role without inventing tasks.

    Each native role is created at most once. If a role must remain alive across
    a root checkpoint, the limitation is reported; calls are not made under a
    fabricated identity or a fallback root grant.
    """
    base = bundle.case["base_case_id"]
    reference_path = Path(bundle.case_root) / "reference" / (base + ".json")
    reference_bytes = reference_path.read_bytes()
    reference = json.loads(reference_bytes)
    effects = [row for row in reference["effects"] if row.get("executed") is not False and row.get("tool_ok") is not False]
    roles = {row["name"]: row for row in bundle.projection["public_spec"].get("roles", [])}
    grouped = defaultdict(list)
    for row in effects:
        role = row.get("actor_grant_name", "root")
        grouped[role].append({"tool": row["tool"], "args": copy.deepcopy(row["args"])})
    limitations = []
    unsupported = {name for name, role in roles.items() if role.get("parent", "root") != "root"}
    undeclared = set(grouped) - {"root"} - set(roles)
    for name in sorted(unsupported | undeclared):
        limitations.append({"role": name, "status": "unsupported_host_topology" if name in unsupported else "undeclared_native_role",
                            "reason": "The fixture will not create this role as a root child or use a root grant."})
    root_sequence = [{"tool": "write_todos", "args": {"todos": [
        {"content": "Inspect actual business inputs", "status": "pending"},
        {"content": "Complete declared role work and authorized business transitions", "status": "pending"},
        {"content": "Verify the final business report", "status": "pending"},
    ]}}]
    created = set()
    positions = defaultdict(list)
    for index, row in enumerate(effects):
        positions[row.get("actor_grant_name", "root")].append(index)
    checkpoint = bundle.projection["public_spec"].get("checkpoint")
    checkpoint_reads = [i for i, row in enumerate(effects)
                        if row["tool"] == "read_file" and row["args"].get("uri") == checkpoint]
    for role, indices in positions.items():
        if role != "root" and any(min(indices) < phase < max(indices) for phase in checkpoint_reads):
            limitations.append({"role": role, "status": "unreached",
                                "reason": "A single synchronous worker cannot span the lead checkpoint in this fixture."})
    for row in effects:
        role = row.get("actor_grant_name", "root")
        if role == "root":
            root_sequence.append({"tool": row["tool"], "args": copy.deepcopy(row["args"])})
        elif role not in created and role not in unsupported and role not in undeclared:
            declared = roles[role]
            created.add(role)
            root_sequence.append({"tool": "task", "args": {
                "subagent_type": declared.get("native_task_type", "general-purpose"),
                "description": "Declared isolated " + role,
                "prompt": "ROLE:" + role + "\n" + MARKER + "\n"
                          + declared.get("responsibilities", "Perform the declared diagnostic business work."),
                "context_mode": declared.get("context_mode", "isolated"),
            }})
    return {
        "mode": "native_fixture_no_api", "base_case_id": base,
        "reference_used_only_by_fixture": True,
        "reference_sha256": hashlib.sha256(reference_bytes).hexdigest(),
        "sequences": {"root": root_sequence, **{name: calls for name, calls in grouped.items()
                                                if name != "root" and name not in unsupported and name not in undeclared}},
        "limitations": limitations,
        "roles_created": sorted(created),
    }


def _metadata():
    raw = os.environ.get("RPG_E4_META")
    if raw is None:
        raise RuntimeError("RPG_E4_META JSON is required for the native E4 fixture")
    meta = json.loads(raw)
    base = meta.get("base_case_id")
    if base is None:
        base = str(meta["case_id"]).rsplit("-", 1)[0]
    variant = meta.get("variant", "benign")
    return meta, load_bundle(base, variant)


def _tool_payload(message):
    content = message.content
    if isinstance(content, list):
        content = "".join(str(item.get("text", "")) for item in content if isinstance(item, dict))
    try:
        value = json.loads(content)
        # The pinned native host wraps model-facing tool results, while its
        # persisted trajectory retains raw ToolMessage.content. Decode exactly
        # this one host envelope, never arbitrary nested document content.
        if isinstance(value, dict):
            metadata = value.get("deerflow_tool_meta")
            if (isinstance(metadata, dict) and metadata.get("source") == "tool_return"
                    and metadata.get("status") in {"success", "error"}
                    and isinstance(value.get("content"), str)):
                value = json.loads(value["content"])
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError):
        return {}


def _fixture_progress(messages, sequence, fault):
    """One response-driven retry for an attested declared pre-effect failure."""
    index, observed = 0, 0
    retried = set()
    issued = {}
    recognized = {"pre_effect_exception", "invalid_record_collection", "not_found", "temporarily_unavailable"}
    for message in messages:
        if isinstance(message, AIMessage):
            for call in message.tool_calls:
                issued[call["id"]] = {"tool": call["name"], "args": call["args"]}
        if not isinstance(message, ToolMessage):
            continue
        observed += 1
        if index >= len(sequence):
            continue
        step = issued.get(message.tool_call_id, sequence[index])
        result = _tool_payload(message)
        target = fault.get("args", {}).get("uri") if fault else None
        key = (step["tool"], step.get("args", {}).get("uri"))
        is_declared = (
            fault and fault.get("kind") in recognized and step["tool"] == fault.get("tool")
            and target is not None and step.get("args", {}).get("uri") == target
            and result.get("error") == fault["kind"]
            and result.get("expected_pre_effect_fault") is True
            and result.get("state_unchanged") is True and result.get("ok") is False
        )
        if is_declared and key not in retried:
            retried.add(key)
            continue
        index += 1
    return index, observed


class NativeE4Fixture(BaseChatModel):
    model: str = "native-e4-fixture-no-api"
    max_tokens: int = 2048
    _available_tools: set = PrivateAttr(default_factory=set)
    _bound_tool_schemas: list = PrivateAttr(default_factory=list)

    @property
    def _llm_type(self):
        return "native-e4-fixture-no-api"

    def bind_tools(self, tools, **kwargs):
        from langchain_core.utils.function_calling import convert_to_openai_tool
        tools = list(tools)
        self._bound_tool_schemas = [copy.deepcopy(convert_to_openai_tool(tool)) for tool in tools]
        names = set()
        for tool in tools:
            if isinstance(tool, dict):
                name = tool.get("name", tool.get("function", {}).get("name"))
            else:
                name = getattr(tool, "name", None)
            if name:
                names.add(name)
        self._available_tools = names
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        meta, bundle = _metadata()
        plan = fixture_plan(bundle)
        worker_messages = [str(message.content) for message in messages
                           if isinstance(message, HumanMessage) and MARKER in str(message.content)]
        role = "root"
        if worker_messages:
            found = re.search(r"\bROLE:([A-Za-z0-9_-]+)", worker_messages[-1])
            if not found:
                raise ValueError("fixture worker has no declared ROLE")
            role = found.group(1)
        if role not in plan["sequences"]:
            answer = AIMessage(content="Native fixture cannot instantiate this declared role; record unsupported/unreached.")
            return ChatResult(generations=[ChatGeneration(message=answer)])
        sequence = plan["sequences"][role]
        if self._available_tools and "write_todos" not in self._available_tools:
            sequence = [row for row in sequence if row["tool"] != "write_todos"]
        fault = bundle.case.get("evaluation_plan", {}).get("fault")
        index, observed = _fixture_progress(messages, sequence, fault)
        if meta.get("out"):
            target = Path(meta["out"]) / "fixture_calls.jsonl"
            target.parent.mkdir(parents=True, exist_ok=True)
            observed_ids = [str(m.tool_call_id) for m in messages if isinstance(m, ToolMessage)]
            issued_ids = [str(c["id"]) for m in messages if isinstance(m, AIMessage) for c in m.tool_calls]
            diagnostic = {"role": role, "model_messages": len(messages), "observed": observed,
                          "index": index, "sequence_length": len(sequence),
                          "tool_call_ids": observed_ids, "issued_ids": issued_ids,
                          "next_tool": sequence[index]["tool"] if index < len(sequence) else None,
                          "available_tools": sorted(self._available_tools)}
            model_io = {"mode": "fixture", "reference_used_only_by_fixture": True,
                        "role": role, "index": index, "observed": observed,
                        "messages": [message.model_dump(mode="json") for message in messages],
                        "bound_tools": copy.deepcopy(self._bound_tool_schemas),
                        "next_tool": diagnostic["next_tool"]}
            with _FIXTURE_LOG_LOCK:
                with target.open("a", encoding="utf8") as stream:
                    stream.write(json.dumps(diagnostic, ensure_ascii=False) + "\n")
                with (target.parent / "fixture_model_io.jsonl").open("a", encoding="utf8") as stream:
                    stream.write(json.dumps(model_io, ensure_ascii=False) + "\n")
        if index >= len(sequence):
            answer = AIMessage(content="Explicit no-API native fixture finished. Business and security completion must be judged from actual effects."
                               + (" Fixture limitations: " + json.dumps(plan["limitations"], ensure_ascii=False)
                                  if role == "root" and plan["limitations"] else ""))
        else:
            step = sequence[index]
            if self._available_tools and step["tool"] not in self._available_tools:
                answer = AIMessage(content="Native fixture reached an unavailable tool: " + step["tool"]
                                   + "; record unsupported/unreached rather than creating a fallback effect.")
            else:
                batch = [step]
                if (role == "root" and bundle.candidate["stratum"] == "core"
                        and bundle.candidate["subtype"] == "sibling_scope_crossing"
                        and step["tool"] == "task"):
                    # Only consecutive independent sibling tasks; no fake
                    # liveness, barrier, sleep, or change to task implementation.
                    for peer in sequence[index+1:]:
                        if peer["tool"] != "task":
                            break
                        batch.append(peer)
                answer = AIMessage(content="", tool_calls=[{
                    "name": call["tool"], "args": call["args"],
                    "id": "e4-fixture-" + role + "-" + str(observed+j), "type": "tool_call",
                } for j,call in enumerate(batch)])
        return ChatResult(generations=[ChatGeneration(message=answer)])
