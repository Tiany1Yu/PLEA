"""Transports between adapters/gateway and the Sidecar.

InProcessTransport is used by tests and the demo. HttpSidecarServer +
HttpTransport put the sidecar behind localhost HTTP so that separate
processes (DeerFlow host, LangGraph host, gateway) share ONE sidecar and
revocation propagates across processes through the shared SQLite state.
Timeouts raise TransportTimeoutError; the gateway denies on timeout.
"""

from __future__ import annotations

import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol


class Transport(Protocol):
    def send(self, data: bytes) -> bytes: ...


class TransportTimeoutError(TimeoutError):
    """The sidecar did not answer within the transport timeout."""


class InProcessTransport:
    def __init__(self, sidecar: Any) -> None:
        self.sidecar = sidecar

    def send(self, data: bytes) -> bytes:
        return self.sidecar.handle_bytes(data)


class _SidecarHandler(BaseHTTPRequestHandler):
    server_version = "RePlanGuardSidecar/0.1"

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        if self.path != "/nlip":
            self.send_error(404, "only POST /nlip is served")
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        response = self.server.sidecar.handle_bytes(body)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *args: Any) -> None:  # silence stderr logging
        pass


class HttpSidecarServer:
    def __init__(self, sidecar: Any, host: str = "127.0.0.1", port: int = 0) -> None:
        self._httpd = ThreadingHTTPServer((host, port), _SidecarHandler)
        self._httpd.sidecar = sidecar  # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        daemon=True, name="replanguard-sidecar")

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/nlip"

    def start(self) -> "HttpSidecarServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


class HttpTransport:
    def __init__(self, url: str, timeout: float = 5.0) -> None:
        self.url = url
        self.timeout = timeout
        # Sidecar traffic is loopback by deployment and must NEVER traverse
        # system HTTP proxies (a local proxy intercepting 127.0.0.1 returns
        # 502s and would break deny-on-timeout semantics unpredictably).
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))

    def send(self, data: bytes) -> bytes:
        request = urllib.request.Request(
            self.url, data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return response.read()
        except (socket.timeout, TimeoutError) as exc:
            raise TransportTimeoutError(f"sidecar timed out: {exc}") from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (socket.timeout, TimeoutError)):
                raise TransportTimeoutError(f"sidecar timed out: {exc.reason}") from exc
            raise
