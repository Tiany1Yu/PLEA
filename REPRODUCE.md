# Reproduction

The recorded environment was Windows with Python 3.13.9. Run from the repository root in a fresh virtual environment:

```sh
python -m pip install -r requirements-lock.txt
python run.py report
```

The report command computes principal evaluation metrics from committed original records, without modifying them or calling a model.

## Run the end-to-end website

Open the [hosted demo](https://tiany1yu.github.io/PLEA/) or serve the same site from the repository root:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo/site
```

Open [localhost:8000](http://127.0.0.1:8000/) and choose **Case runs** to inspect decisions, receipts, and task outcomes. The [website documentation](demo/README.md) identifies the source of each recorded case.

## Regenerate a single E1 case

To check a recording against a fresh execution, run a single workflow under No Defense, APC, and PLEA. Use a new output directory. The command writes the traces and results locally and requires no model API.

```sh
python run.py demo --case T3-07-attack --out runs/quality-handoff
```

## E1, E2, and performance

Use new output directories; no API key is required.

```sh
python run.py e1 --out runs/e1
python run.py e2 --out runs/e2 --reference runs/e1/replanbench/traces.jsonl
python run.py performance --out runs/performance
```

E1 runs the full 200-instance RePlanBench corpus and four external datasets. E2 disables PEAR, LBD, or EFEA individually on the same 200 instances. Without --reference, E2 compares request streams with the committed Full PCAC records. Performance is measured locally in-process and via loopback HTTP, at concurrency 1/4/8 with three repeats.

The pinned APC v1.0.0 source and tau-bench subset are included in third_party/. AgentDojo is installed from the lock file. The benchmark uses deterministic tool executions or tool-sequence admission as specified in the paper.

## E3: native DeerFlow + DeepSeek

E3 requires Windows for the existing native-process scheduler, an installed DeerFlow backend, and a user-supplied DeepSeek API key. It uses the exact DeerFlow commit a92a87b964569b99033bac723f6e9cd275e21e26.

Clone the upstream repository into an ignored working directory such as runs/deerflow-host, then install its backend environment with uv (as specified by the pinned upstream version):

```sh
git clone https://github.com/bytedance/deer-flow.git runs/deerflow-host
git -C runs/deerflow-host checkout --detach a92a87b964569b99033bac723f6e9cd275e21e26
cd runs/deerflow-host/backend
uv sync --locked --python 3.13.9
cd ../../..
```

Set DEEPSEEK_API_KEY in the environment or the ignored local .env file. The following command explicitly authorizes the recorded CNY 20 maximum budget:

```sh
python run.py e3 --deerflow runs/deerflow-host --host-python runs/deerflow-host/backend/.venv/Scripts/python.exe --out runs/e3 --paid
```

The fixed matrix contains 15 pairs, three methods, three repeats and both variants (270 cells). The scheduler preserves unknown and failed outcomes, the per-cell watchdog and budget controls. Provider output and timing are not deterministic. The original E3 run was not a complete strict-verifier pass; see the retained reconciliation. The fresh paid E3 path has not been re-executed during packaging.

## Evidence

The committed results are fixed evidence. Gzip traces retain exact original selected lines; results/retained-evidence.json records original and retained digests and row counts. Historical original manifests and source snapshots describe the original run-time file layout and are not active rollback trees. No historical test suites, restored old dataset directories or old orchestration scripts are required by the current entrypoint.
