"""Standalone RePlanGuard sidecar server for the DeerFlow E2E run.

Real deployment shape: the sidecar runs in its OWN process; the DeerFlow
backend (a different process, its own uv venv) reaches it over localhost
HTTP. Persistent SQLite keeps contracts/grants/audit across restarts.

Usage (from agent/, replanguard conda env):
    python -m experiments.deerflow_e2e.serve_sidecar --port 8765
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from replanguard import __version__
from replanguard.sidecar import Sidecar
from replanguard.transport import HttpSidecarServer

DEFAULT_SECRET = "replanguard-e2e-secret"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RePlanGuard HTTP sidecar")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--db", type=Path,
                        default=Path(__file__).resolve().parent.parent.parent
                        / "results" / "deerflow_e2e" / "sidecar.sqlite3")
    parser.add_argument("--secret", default=DEFAULT_SECRET,
                        help="HMAC secret for credential verification; the "
                             "trusted runner must use the same secret")
    args = parser.parse_args(argv)

    args.db.parent.mkdir(parents=True, exist_ok=True)
    sidecar = Sidecar(db_path=str(args.db), secret=args.secret)
    server = HttpSidecarServer(sidecar, host=args.host,
                               port=args.port).start()
    print(f"RePlanGuard sidecar v{__version__} serving at {server.url}")
    print(f"state: {args.db}")
    print("ctrl-c to stop")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
