# PLEA

**Plan- and Lifecycle-aware Effect Admission** is an authorization layer for agents acting on a user's behalf. A tool request can outlive the plan or delegation that authorized it. PLEA checks the caller's current authority immediately before dispatch, so a retired worker loses access while other agents can finish the task.

**[Open the end-to-end demo](https://tiany1yu.github.io/PLEA/)** · [English technical report (PDF)](docs/PLEA-Technical-Report.pdf) · [Evaluation results](results/README.md) · [Reproduction guide](REPRODUCE.md)

## Follow a delegation through the demo

Open **Case runs** and choose **Quality handoff**. A reviewer delegates a check to a verifier, then retires. When the verifier tries to write the quality record, compare the decision under No Defense, APC, and PLEA. The timeline shows the original delegation, the retirement event, the tool request, and the final task outcome.

The website replays recorded executions and needs no API key. To serve the same demo locally, run the following command from the repository root and open [localhost:8000](http://127.0.0.1:8000/).

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo/site
```

## Reproduce the results

With Python 3.13 in a fresh virtual environment, install the pinned dependencies and compute the metrics from the committed records.

```sh
python -m pip install -r requirements-lock.txt
python run.py report
```

RePlanBench pairs 100 benign workflows with 100 attack variants. In the controlled evaluation, PLEA completed the legitimate task without a prohibited effect in **100/100** attack workflows. The native-session APC baseline did so in **73/100**. Both completed **100/100** benign workflows. The [reproduction guide](REPRODUCE.md) also covers the module ablations, latency measurements, and separate model-driven DeerFlow evaluation.

## Repository guide

| Path | Contents |
| --- | --- |
| [PLEA/](PLEA/) | Authorization grants, delegation lifecycle, and admission at tool dispatch |
| [adapters/](adapters/) | Host integration for DeerFlow and LangGraph |
| [replanbench/](replanbench/) | Workflow pairs and task and safety checks |
| [experiments/](experiments/) and [bench_experiments/](bench_experiments/) | Experiment runners used by `run.py` |
| [results/](results/) | Recorded evaluations, metrics, and evidence manifests |
| [demo/](demo/) | Interactive website, case data, and editable illustrations |

Submitted to [NDSS SafeOSE '27, Area 06 — Single-agent access control and cross-agent privilege delegation](https://safe-ose.github.io/hackathons.html#focus-detail-6). The project uses the [Apache License 2.0](LICENSE). Upstream components have their own [licenses and notices](THIRD_PARTY_NOTICES.md).
