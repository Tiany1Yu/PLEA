# RePlanGuard demo reproduction

## Online

- Project: https://tiany1yu.github.io/PLEA/
- Interactive three-run replay: https://tiany1yu.github.io/PLEA/watchdemo.html

## Local preview

From the repository root:

    python -m http.server 8000 --bind 127.0.0.1 --directory demo/site

Open http://127.0.0.1:8000/. The site is static; no server-side model, credentials or external tool execution is required.

## Replays

Choose T1-10, T3-07 or T3-12. The player opens at the protected effect. Drag any of the three defense tracks to inspect the same point in every run, or append `&at=start` to the case URL to begin at the first event. When APC and RePlanGuard diverge, the mechanism note explains their recorded outcomes. For T3-07, compare the revocation at `&step=25` with the late write at `&step=26`.

## Provenance

The three replays were selected from a separate frozen 60-case screening (180 recorded executions, seven strict three-way wins). This is the Demo screening population, not the final E1 100-pair RePlanBench result. Each replay's source digests and reset-state provenance are included in the JSON record and data/BUILD_MANIFEST.json.

## Fresh executable demonstration

The static site is the reviewer-facing replay. For a fresh local execution using the actual current benchmark runner, return to the NDSS project root and run:

    python run.py demo --case T3-07-attack --out runs/demo

Open runs/demo/demo.html. This is a deterministic three-arm run, not an LLM interaction.
