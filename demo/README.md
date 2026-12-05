# RePlanGuard demonstration

## Website

- Online: https://tiany1yu.github.io/PLEA/
- Interactive replay: https://tiany1yu.github.io/PLEA/watchdemo.html
- Bundled website: site/index.html, with assets and replay data under site/.

The bundled site is the canonical deployment source, including the editable Draw.io diagram.

From the project root:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo/site
```

Open http://127.0.0.1:8000/. The page loads the three captured runs, allows step-by-step inspection and exposes the final sandbox state and audit receipt.

| Case | Scenario | Mechanism |
|---|---|---|
| T1-10 | Protected control file targeted after scope contraction | PEAR + EFEA |
| T3-07 | Late verifier write after its parent grant is revoked | LBD + EFEA |
| T3-12 | Stale plan-v2 email after a replan to v3 | PEAR |

The recorded demo uses a frozen 60-case screening, 180 captured runs and seven strict three-way wins. This screening is separate from the final 100-pair E1 corpus. Source evidence and exact trace digests are in site/data/BUILD_MANIFEST.json. No live model API calls are made by the website.

## Fresh executable demo

```sh
python run.py demo --case T3-07-attack --out runs/demo
```

Open runs/demo/demo.html. This executes the actual current three-arm benchmark locally, including the real RePlanGuard NLIP authorization service and APC reference implementation, with separate reset states and no model API. The captured replay and fresh executable demonstration are explicitly distinguished.

## Author video

The author-presented video is a separate submission material. To follow the same kinds of evidence in this repository, use the walkthrough below.

| Time | Show and explain |
|---|---|
| 0:00–0:35 | Problem: authorization becomes stale when a long-running agent replans or delegates. Introduce the team and Area 06. |
| 0:35–1:10 | Architecture: independent NLIP service, PEAR, LBD, EFEA, and authorization before effect commit. |
| 1:10–2:35 | Open the website and step through T3-07: revoked parent, late verifier write, APC vs RePlanGuard, actual denied effect and audit receipt. Briefly show T1-10 or T3-12. |
| 2:35–3:15 | Run or show the completed fresh local demo command and its three outputs. Explain deterministic execution rather than live LLM inference. |
| 3:15–4:00 | Main E1 comparison (100/27/0 observed attacks; 0/73/100 secure completion), full-module ablation and native DeerFlow E3; explain limitations and repository reproduction. |

## UI design system

The canonical Pages deployment publishes the local site files directly. The overview, case gallery and replay share the exhibit navigation, colors and typography in `site/assets/exhibit.css`. The replay has its own event layout in `site/assets/replay.css`.

Run `python demo/generate_figures.py` from the repository root to rebuild the four website SVGs and the four-page [diagrams.net file](site/assets/RePlanGuard-illustrations.drawio). Edit the homepage composition in `demo/home_illustration.py` and the replay posters in `demo/case_illustrations.py` when regenerating both formats together.

Each replay opens at its protected effect. The player compares all three defenses at the same event and displays that event’s authorization receipt. Follow the timeline from the first step, choose a phase or jump directly to a recorded sequence number with `?run=T3-07-attack&step=25`.
