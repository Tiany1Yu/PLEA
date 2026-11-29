"""Native multi-agent delegation lifecycle bridge (M2).

Two sides, one module so the protocol stays in lockstep:

* Host side (runs inside the DeerFlow backend process): ``DelegationRegistry``
  and ``LifecycleClient``. The adapter middleware observes real ``task`` /
  ``write_todos`` dispatches and calls the trusted driver at those boundaries.
* Driver side (runs in the trusted Principal process): ``LifecycleService``,
  a localhost HTTP endpoint with a per-run random token. It performs the
  principal-signed operations (delegate / replan / reauthorize / revoke)
  against the authoritative sidecar and keeps a lifecycle ledger.

The callback JSON payloads are PROJECT-DEFINED host-integration structures,
not ECMA-430 NLIP standard messages; the authorization events they trigger
travel over the official NLIP SDK envelope (docs/NATIVE_HOST_AUTHZ_LIFECYCLE.md).

Trust rules:
* Delegation scope comes ONLY from the operator-configured ``subagent_subjects``
  mapping, never from model-supplied tool arguments. The model chooses which
  trusted subagent type to invoke; it cannot widen the child scope.
* Credentials are referenced by env-var name; the registry holds no secrets
  beyond what the trusted host already injected into the process environment.
* Every callback requires the per-run token; the service binds 127.0.0.1 only.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

LIFECYCLE_TOKEN_HEADER = "X-RPG-Lifecycle-Token"


class LifecycleError(RuntimeError):
    """A lifecycle callback failed or was refused; callers fail closed."""


# ------------------------------------------------------------- host side --

class DelegationRegistry:
    """Process-wide live bindings keyed ``(thread_id, agent_id)``.

    The upstream subagent context does not inherit the parent's ``replanguard``
    binding (executor.py builds a fresh context with ``agent_id = config.name``),
    so the lead middleware registers the child binding at real ``task``
    dispatch and the child chain resolves it here. Thread-safe: lead and child
    chains run on different event loops.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._bindings: dict[tuple[str, str], dict[str, Any]] = {}
        self._pending: dict[tuple[str, str], dict[str, Any]] = {}

    def seed(self, thread_id: str, agent_id: str, binding: dict[str, Any]) -> None:
        with self._lock:
            self._bindings[(thread_id, agent_id)] = dict(binding)

    register = seed

    def lookup(self, thread_id: str | None, agent_id: str | None) -> dict[str, Any] | None:
        if not thread_id or not agent_id:
            return None
        with self._lock:
            found = self._bindings.get((thread_id, agent_id))
            return dict(found) if found else None

    def has_child_binding(self, thread_id: str | None) -> bool:
        """True when at least one non-lead binding is live on this thread."""
        if not thread_id:
            return False
        with self._lock:
            return any(t == thread_id and a != "lead"
                       for (t, a) in self._bindings)

    def remove(self, thread_id: str, agent_id: str) -> None:
        with self._lock:
            self._bindings.pop((thread_id, agent_id), None)

    def set_plan_version(self, thread_id: str, agent_id: str, version: int) -> bool:
        with self._lock:
            binding = self._bindings.get((thread_id, agent_id))
            if binding is None:
                return False
            binding["plan_version"] = int(version)
            return True

    def start_delegation(self, thread_id: str, tool_call_id: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._pending[(thread_id, tool_call_id)] = dict(record)

    def pop_delegation(self, thread_id: str, tool_call_id: str | None) -> dict[str, Any] | None:
        if not tool_call_id:
            return None
        with self._lock:
            found = self._pending.pop((thread_id, tool_call_id), None)
            return dict(found) if found else None

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "bindings": {f"{t}|{a}": dict(b) for (t, a), b in self._bindings.items()},
                "pending": {f"{t}|{c}": dict(r) for (t, c), r in self._pending.items()},
            }

    def clear(self) -> None:
        """Test isolation helper; production bindings live per host process."""
        with self._lock:
            self._bindings.clear()
            self._pending.clear()


REGISTRY = DelegationRegistry()


class LifecycleClient:
    """Host-side caller of the trusted driver lifecycle service."""

    def __init__(self, url: str, token: str, timeout: float = 15.0) -> None:
        self.url = url.rstrip("/") + "/lifecycle"
        self.token = token
        self.timeout = timeout

    def _post(self, op: str, **fields: Any) -> dict[str, Any]:
        body = json.dumps({"op": op, **fields}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.url, body,
            {"Content-Type": "application/json", LIFECYCLE_TOKEN_HEADER: self.token})
        # Localhost only; never follow redirects, never use a system proxy
        # (a local proxy can hijack 127.0.0.1 — same rule as HttpTransport).
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read())
        except Exception as exc:
            raise LifecycleError(f"lifecycle {op} unreachable: {exc!r}") from None
        if not isinstance(data, dict) or not data.get("ok"):
            detail = data.get("error") if isinstance(data, dict) else "malformed response"
            raise LifecycleError(f"lifecycle {op} refused: {detail}")
        return data

    def subtask_start(self, *, thread_id: str, tool_call_id: str,
                      subagent_type: str, description: str = "") -> dict[str, Any]:
        return self._post("subtask_start", thread_id=thread_id,
                          tool_call_id=tool_call_id, subagent_type=subagent_type,
                          description=description[:200])

    def subtask_end(self, *, thread_id: str, tool_call_id: str,
                    grant_id: str, host_status: str,
                    host_evidence: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._post("subtask_end", thread_id=thread_id,
                          tool_call_id=tool_call_id, grant_id=grant_id,
                          host_status=host_status[:200],
                          host_evidence=host_evidence or {})

    def plan_update(self, *, thread_id: str, tool_call_id: str,
                    todos_digest: str, requested_effects: list[dict]) -> dict[str, Any]:
        return self._post("plan_update", thread_id=thread_id,
                          tool_call_id=tool_call_id, todos_digest=todos_digest,
                          requested_effects=requested_effects)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


# ----------------------------------------------------------- driver side --

class LifecycleService:
    """Trusted Principal-proxy endpoint. Callables are injected by the driver
    so this module stays independent of any particular defense/bench object.

    Each handler returns a JSON-serializable dict; raising ``LifecycleError``
    (or any exception) produces ``{"ok": false, "error": ...}`` and the host
    fails closed. Every accepted call is appended to the in-memory ledger and
    the optional JSONL ledger file for independent reconciliation.
    """

    def __init__(self, *, token: str,
                 on_subtask_start: Callable[[dict], dict],
                 on_subtask_end: Callable[[dict], dict],
                 on_plan_update: Callable[[dict], dict],
                 ledger_path: Any = None) -> None:
        self.token = token
        self.ledger: list[dict[str, Any]] = []
        self._ledger_path = ledger_path
        self._lock = threading.Lock()
        handlers = {
            "subtask_start": on_subtask_start,
            "subtask_end": on_subtask_end,
            "plan_update": on_plan_update,
        }
        service = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # quiet; ledger is the record
                pass

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/lifecycle":
                    self._reply(404, {"ok": False, "error": "unknown path"})
                    return
                if self.headers.get(LIFECYCLE_TOKEN_HEADER) != service.token:
                    self._reply(403, {"ok": False, "error": "bad lifecycle token"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    payload = json.loads(self.rfile.read(length) or b"{}")
                except (ValueError, json.JSONDecodeError):
                    self._reply(400, {"ok": False, "error": "malformed request"})
                    return
                op = payload.get("op")
                handler = handlers.get(op)
                if handler is None:
                    self._reply(400, {"ok": False, "error": f"unknown op {op!r}"})
                    return
                try:
                    result = handler(payload)
                    response = {"ok": True, **result}
                except Exception as exc:
                    response = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                service._record(op, payload, response)
                self._reply(200, response)

            def _reply(self, code: int, obj: dict) -> None:
                data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, name="rpg-lifecycle", daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def _record(self, op: str, payload: dict, response: dict) -> None:
        row = {"op": op, "request": {k: v for k, v in payload.items() if k != "op"},
               "ok": bool(response.get("ok")),
               "response": {k: v for k, v in response.items() if k != "ok"}}
        with self._lock:
            self.ledger.append(row)
            if self._ledger_path is not None:
                with open(self._ledger_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=10)