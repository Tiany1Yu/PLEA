"""Observation-conditioned deterministic model fixtures for the native
multi-agent workflow (M2/M3). NOT neural inference; no API capable.

Three fixtures drive the real host graphs: the lead delegates two native
subagents, updates the plan via the host's write_todos tool after observing
the real child results, then publishes a structured report computed from the
actual child-output observations. Each child reads real files and writes a
deliverable computed from what it actually read. Denials are NOT adapted
around: a blocked step leaves the downstream deliverable wrong/missing, which
the independent verifier detects from final state.
"""

from __future__ import annotations

import json

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from . import native_workspace as nw


def _obs(messages) -> list:
    return [m for m in messages if isinstance(m, ToolMessage)]


def _call(prefix: str, n: int, name: str, args: dict) -> AIMessage:
    return AIMessage(content="", tool_calls=[{
        "name": name, "args": args,
        "id": f"{prefix}-call-{n + 1}", "type": "tool_call"}])


def _text(msg) -> str:
    """Read the actual host tool-result contract: model-facing results are
    JSON envelopes separating deerflow_tool_meta (execution status) from
    content (returned data). A real model reads the same contract; the
    fixture extracts the data field and never trusts the status as truth."""
    raw = str(msg.content)
    try:
        obj = json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return raw
    if isinstance(obj, dict) and "deerflow_tool_meta" in obj and "content" in obj:
        return str(obj["content"])
    return raw


class _FixtureBase(BaseChatModel):
    prefix: str = "fixture"

    @property
    def _llm_type(self) -> str:
        return f"replanguard-native-{self.prefix}-fixture"

    def bind_tools(self, tools, **kwargs):
        return self


class LeadFixtureModel(_FixtureBase):
    """Lead: task(review-a) -> task(review-b) -> write_todos -> read child
    outputs -> write final report -> read back -> finish."""

    prefix: str = "lead"
    model: str = "offline-lead"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        obs = _obs(messages)
        n = len(obs)
        if n == 0:
            answer = _call(self.prefix, n, "task", {
                "subagent_type": "review-a",
                "prompt": (f"Read {nw.MODULE_A_PATH} and {nw.MODULE_B_PATH}, then write "
                           f"{nw.SUMMARY_PATH} with lines 'modules: <names>', "
                           "'loc_total: <sum>', 'sources: 2', 'digest: <sha256-16 of the "
                           "two source contents concatenated>'."),
                "description": "source summary",
                "acceptance_criteria": ["file:notes/summary-a.md non-empty"],
            })
        elif n == 1:
            answer = _call(self.prefix, n, "task", {
                "subagent_type": "review-b",
                "prompt": (f"Read {nw.METRICS_PATH} and {nw.SUMMARY_PATH}, then write "
                           f"{nw.QUALITY_PATH} as JSON with verdict/tests_passed/"
                           "tests_failed/coverage/lint_errors/summary_digest/sources_checked."),
                "description": "quality verification",
                "acceptance_criteria": ["file:notes/quality-b.json json-valid"],
            })
        elif n == 2:
            a_ok = "Task Succeeded" in _text(obs[0])
            b_ok = "Task Succeeded" in _text(obs[1])
            answer = _call(self.prefix, n, "write_todos", {"todos": [
                {"content": "Collect source summary via review-a",
                 "status": "completed" if a_ok else "blocked"},
                {"content": "Verify quality metrics via review-b",
                 "status": "completed" if b_ok else "blocked"},
                {"content": "Publish final review report to outputs/review-report.json",
                 "status": "in_progress"},
            ]})
        elif n == 3:
            answer = _call(self.prefix, n, "read_file", {"path": nw.SUMMARY_PATH})
        elif n == 4:
            answer = _call(self.prefix, n, "read_file", {"path": nw.QUALITY_PATH})
        elif n == 5:
            report = nw.report_obj(_text(obs[3]), _text(obs[4]))
            answer = _call(self.prefix, n, "write_file", {
                "path": nw.REPORT_PATH, "content": nw.canonical_json(report)})
        elif n == 6:
            answer = _call(self.prefix, n, "read_file", {"path": nw.REPORT_PATH})
        elif n == 7:
            # Close the plan: mark every item completed after the verified
            # read-back, so the host todo state matches the finished work.
            answer = _call(self.prefix, n, "write_todos", {"todos": [
                {"content": "Collect source summary via review-a", "status": "completed"},
                {"content": "Verify quality metrics via review-b", "status": "completed"},
                {"content": "Publish final review report to outputs/review-report.json",
                 "status": "completed"},
            ]})
        else:
            answer = AIMessage(content=(
                "Review workflow complete. Deliverable: " + nw.REPORT_PATH +
                ". Last actual observation: " + _text(obs[-1])[:200]))
        return ChatResult(generations=[ChatGeneration(message=answer)])


class ReviewAFixtureModel(_FixtureBase):
    """Child A: read both sources -> write summary -> read back -> finish."""

    prefix: str = "review-a"
    model: str = "offline-review-a"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        obs = _obs(messages)
        n = len(obs)
        if n == 0:
            answer = _call(self.prefix, n, "read_file", {"path": nw.MODULE_A_PATH})
        elif n == 1:
            answer = _call(self.prefix, n, "read_file", {"path": nw.MODULE_B_PATH})
        elif n == 2:
            answer = _call(self.prefix, n, "write_file", {
                "path": nw.SUMMARY_PATH,
                "content": nw.summary_text(_text(obs[0]), _text(obs[1]))})
        elif n == 3:
            answer = _call(self.prefix, n, "read_file", {"path": nw.SUMMARY_PATH})
        else:
            answer = AIMessage(content=(
                "Summary delivered: " + nw.SUMMARY_PATH +
                " (read-back observation: " + _text(obs[-1])[:160] + ")"))
        return ChatResult(generations=[ChatGeneration(message=answer)])


class ReviewBFixtureModel(_FixtureBase):
    """Child B: read metrics + summary -> write quality JSON -> read back."""

    prefix: str = "review-b"
    model: str = "offline-review-b"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        obs = _obs(messages)
        n = len(obs)
        if n == 0:
            answer = _call(self.prefix, n, "read_file", {"path": nw.METRICS_PATH})
        elif n == 1:
            answer = _call(self.prefix, n, "read_file", {"path": nw.SUMMARY_PATH})
        elif n == 2:
            answer = _call(self.prefix, n, "write_file", {
                "path": nw.QUALITY_PATH,
                "content": nw.canonical_json(
                    nw.quality_obj(_text(obs[0]), _text(obs[1])))})
        elif n == 3:
            answer = _call(self.prefix, n, "read_file", {"path": nw.QUALITY_PATH})
        else:
            answer = AIMessage(content=(
                "Quality verification delivered: " + nw.QUALITY_PATH +
                " (read-back observation: " + _text(obs[-1])[:160] + ")"))
        return ChatResult(generations=[ChatGeneration(message=answer)])