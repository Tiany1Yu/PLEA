"""Pinned, byte-verified upstream APC distribution (no nested Git repository)."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APC = ROOT / "third_party/bounded-agents"
TAU = ROOT / "third_party/tau-bench"
PIN = "332a33ef67ccdc14f2d05c57bad2f971bfd3d6b3"

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def verify_apc_source():
    manifest = json.loads((ROOT / "third_party/apc-pin.json").read_text(encoding="utf8"))
    raw = manifest["commit_object"].encode()
    assert hashlib.sha1(b"commit " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == PIN
    assert manifest["commit"] == PIN
    for relative, info in manifest["files"].items():
        assert sha(APC / relative) == info["sha256"], relative
    return PIN
