"""Private loopback NLIP worker; only the trusted harness starts this process."""
import json
import sys
from datetime import datetime
from replanguard import Sidecar, ManualClock, HttpSidecarServer, DefenseFlags
from replanguard.nlip import SDK_AVAILABLE

def main():
    config = json.loads(sys.stdin.readline())
    if not SDK_AVAILABLE:
        raise RuntimeError("Official nlip_sdk is required for integrated evaluation")
    clock = ManualClock(datetime.fromisoformat(config["now"]))
    ablation = config.get("ablation")
    flags = DefenseFlags.full() if ablation in (None, "EFEA_Off") else DefenseFlags.ablation(ablation)
    sidecar = Sidecar(db_path=config["db_path"], secret=config["secret"], clock=clock, flags=flags)
    server = HttpSidecarServer(sidecar).start()
    print(json.dumps({"url": server.url}), flush=True)
    try:
        # A separate, trusted harness control channel; never exposed as an agent tool.
        for line in sys.stdin:
            message = json.loads(line)
            if message.get("op") == "clock":
                clock.set(datetime.fromisoformat(message["now"]))
                print(json.dumps({"ok": True}), flush=True)
            elif message.get("op") == "stop":
                break
    finally:
        server.stop()
        print(json.dumps({"audit": sidecar.registry.audit_entries()}, default=str), flush=True)

if __name__ == "__main__":
    main()
