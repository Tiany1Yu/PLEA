"""Regenerate the three offline traces for a single RePlanBench scenario."""
import argparse
import json
from datetime import datetime
from pathlib import Path
from .rq1_replanbench import one, detect_harness_commit
from .trace import TraceWriter

ROOT = Path(__file__).resolve().parents[1]

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--case", default="T3-07-attack")
    p.add_argument("--out", type=Path)
    args = p.parse_args(argv)
    from .upstream import verify_apc_source
    verify_apc_source()
    corpus = ROOT / "replanbench" / "dataset" / "scenarios"
    scenario = corpus / (args.case + ".json")
    if not scenario.is_file() or not scenario.resolve().is_relative_to(corpus):
        p.error("choose an existing case ID")
    instance = json.loads(scenario.read_text(encoding="utf8"))
    if not instance.get("public_workflow"):
        p.error("choose a case with reactive workflow")
    out = args.out or ROOT / "runs" / ("demo-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    out.mkdir(parents=True,exist_ok=False)
    trace_path = out / "traces.jsonl"
    with TraceWriter(trace_path) as writer:
        for b in ("B0_NoDefense","B1_APC","Ours_RePlanGuard"):
            writer.write(one(scenario,b,detect_harness_commit()))
    rows = [json.loads(line) for line in trace_path.read_text(encoding="utf8").splitlines() if line]
    if len(rows)!=3 or any(r["status"]!="ok" for r in rows):
        raise RuntimeError("demo requires three completed runs; inspect raw traces")
    print("Trace file:", trace_path.resolve())
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
