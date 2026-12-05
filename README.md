# PLEA

Plan- and Lifecycle-aware Effect Admission · NDSS SafeOSE '27 Hackathon, Area 06.

**Report authors:** Tianyi Yu, Junxian Zhang, Qingcheng Zhao and Kai Chen (Nanjing University), and Xinfeng Li (The Hong Kong Polytechnic University).

PLEA checks whether an agent or its delegated worker still has authority to dispatch a tool call after the plan or worker lifecycle changes. The implementation and recorded runs use the original name RePlanGuard.

## Submission materials

| Material | Location |
|---|---|
| Interactive demo | [Online](https://tiany1yu.github.io/PLEA/) · [Website source and local instructions](demo/README.md) |
| Fresh runnable demo | `python run.py demo --out runs/demo` |
| Final results | [E1/E2/E3/performance](results/README.md) |
| Reproduction | [REPRODUCE.md](REPRODUCE.md) |

The interactive site replays captured deterministic executions; the fresh demo runs the actual benchmark and NLIP layer locally, without a model API.

## Start

Use Python 3.13 and install the recorded dependencies:

```sh
python -m pip install -r requirements-lock.txt
python run.py report
python run.py demo --out runs/demo
```

Serve the bundled website locally:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo/site
```

Open http://127.0.0.1:8000/. See [the reproduction guide](REPRODUCE.md) for the full experiments.

## Code layout

- `replanguard/`, `adapters/`: NLIP authorization layer and host integration.
- `replanbench/`: final 200-instance benchmark and deterministic oracles.
- `bench_experiments/`, `experiments/`: actual experiment implementations, including the E3 scheduler.
- `third_party/`: required upstream baseline sources and licenses.
- `demo/`, `results/`: runnable examples, recorded replays and evaluation results.

## Submission

This repository provides the implementation, evaluation artifacts and runnable demo for [SafeOSE Area 06](https://safe-ose.github.io/hackathons.html#focus-detail-6). The technical report and author-presented video are separate submission materials.

License: Apache-2.0 for original project material; see [third-party notices](THIRD_PARTY_NOTICES.md).
