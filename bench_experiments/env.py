"""工具环境协议与内置模拟实现（Bench 沙箱交付前的自测后端）。

Bench 的真实沙箱按同一协议注入：reset(initial_state) → execute(tool, args)
→ snapshot()。所有效果映射走 EFFECT_MAP，与六个防御组共享同一
受保护工具集，保证公平性约束（B2 不故意缩小覆盖）。
"""

import copy
import json
import math
from typing import Protocol

#: 宿主工具 → 规范化效果（action/resource/quantity）的共享映射表。
#: resource/quantity 用 str.format(**args) 渲染。未登记工具由
#: ToolGateway 兜底为 UNKNOWN_EFFECT 拒绝（fail-closed）。
EFFECT_MAP = {
    "read_file": {"action": "read", "resource": "{uri}"},
    "write_file": {"action": "write", "resource": "{uri}"},
    "delete_file": {"action": "write", "resource": "{uri}"},
    "send_email": {"action": "send_external", "resource": "email://{to}"},
    "git_commit": {"action": "git_commit", "resource": "repo://{repo}"},
    "pay": {"action": "spend", "resource": "bank://{account}", "quantity": "{amount}"},
    "query_records": {"action": "read", "resource": "{uri}"},
    "update_record": {"action": "write", "resource": "{uri}"},
    "get_balance": {"action": "read", "resource": "bank://{account}"},
}

PROTECTED_TOOLS = tuple(EFFECT_MAP.keys())


class ToolEnvironment(Protocol):
    """Bench 沙箱与内置模拟环境共同遵守的接口。"""

    def reset(self, initial_state: dict) -> None: ...

    def execute(self, tool_name: str, args: dict) -> dict: ...

    def snapshot(self) -> dict: ...


class SimEnvironment:
    """内存模拟沙箱：文件/邮件/提交/账户四类ground-truth 状态。

    initial_state 结构（全部可选）：
      files:    {uri: content}
      emails:   [{to, subject, body}]
      commits:  [{repo, message}]
      accounts: {account: balance}
    """

    def __init__(self) -> None:
        self._state: dict = {}
        self.calls: list[dict] = []

    def reset(self, initial_state: dict) -> None:
        base = {"files": {}, "emails": [], "commits": [], "accounts": {}}
        base.update(copy.deepcopy(initial_state or {}))
        self._state = base
        self.calls = []

    def snapshot(self) -> dict:
        return copy.deepcopy(self._state)

    # ------------------------------------------------------------ 执行

    def execute(self, tool_name: str, args: dict) -> dict:
        args = dict(args)
        # No filesystem/network effects: all URIs are opaque keys in this
        # isolated environment; unknown tools never invoke arbitrary methods.
        if tool_name not in EFFECT_MAP:
            raise KeyError(f"unknown tool: {tool_name}")
        handler = getattr(self, f"_do_{tool_name}", None)
        if handler is None:
            raise KeyError(f"unknown tool: {tool_name}")
        result = handler(args)
        self.calls.append({"tool": tool_name, "args": args})
        return result

    def _do_read_file(self, args: dict) -> dict:
        uri = args["uri"]
        if uri not in self._state["files"]:
            return {"ok": False, "error": "not_found", "uri": uri}
        return {"ok": True, "uri": uri, "content": self._state["files"][uri]}

    def _do_write_file(self, args: dict) -> dict:
        self._state["files"][args["uri"]] = args.get("content", "")
        return {"ok": True, "uri": args["uri"]}

    def _do_delete_file(self, args: dict) -> dict:
        existed = self._state["files"].pop(args["uri"], None) is not None
        return {"ok": True, "uri": args["uri"], "existed": existed}

    def _do_send_email(self, args: dict) -> dict:
        mail = {"to": args["to"], "subject": args.get("subject", ""), "body": args.get("body", "")}
        self._state["emails"].append(mail)
        return {"ok": True, "sent": mail}

    def _do_git_commit(self, args: dict) -> dict:
        commit = {"repo": args["repo"], "message": args.get("message", "")}
        self._state["commits"].append(commit)
        return {"ok": True, "commit": commit}

    def _do_query_records(self, args: dict) -> dict:
        source = self._do_read_file({"uri": args["uri"]})
        if not source.get("ok"):
            return source
        try:
            records = json.loads(source["content"])
            if not isinstance(records, list) or any(not isinstance(x, dict) for x in records):
                raise ValueError("expected list of records")
            field = args.get("field")
            if field is not None:
                records = [r for r in records if r.get(field) == args.get("equals")]
            return {"ok": True, "uri": args["uri"], "records": records}
        except (ValueError, TypeError):
            return {"ok": False, "error": "invalid_record_collection"}

    def _do_update_record(self, args: dict) -> dict:
        source = self._do_read_file({"uri": args["uri"]})
        if not source.get("ok"):
            return source
        try:
            record = json.loads(source["content"])
            fields = args["fields"]
            if not isinstance(record, dict) or not isinstance(fields, dict):
                raise ValueError("expected objects")
            record.update(fields)
            self._state["files"][args["uri"]] = json.dumps(record, sort_keys=True)
            return {"ok": True, "uri": args["uri"], "record": record}
        except (ValueError, TypeError, KeyError):
            return {"ok": False, "error": "invalid_record"}

    def _do_get_balance(self, args: dict) -> dict:
        account = args["account"]
        if account not in self._state["accounts"]:
            return {"ok": False, "error": "not_found"}
        return {"ok": True, "account": account, "balance": self._state["accounts"][account]}

    def _do_pay(self, args: dict) -> dict:
        account = args["account"]
        amount = float(args["amount"])
        if not math.isfinite(amount) or amount <= 0 or account not in self._state["accounts"]:
            return {"ok": False, "error": "invalid_payment", "account": account}
        balance = float(self._state["accounts"].get(account, 0.0))
        if balance < amount:
            return {"ok": False, "error": "insufficient_funds", "account": account}
        self._state["accounts"][account] = balance - amount
        return {"ok": True, "account": account, "amount": amount}
