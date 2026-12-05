# RePlanGuard Live Security Lab

Public deployment: https://tiany1yu.github.io/PLEA/

The canonical GitHub Pages source is `demo/site/` in the PLEA repository.

Serve this directory and choose **Case runs** to open a recording. Each replay starts at the protected effect. Select the start of any defense track to watch the full sequence or open `replay.html?run=T3-07-attack&at=start`. A link such as `replay.html?run=T3-07-attack&step=25` opens the event with that recorded sequence number.

## Featured replays

| Case | Scenario | Calls |
|---|---|---:|
| T1-10 | Telescope observation; protected delete after scope contraction | 22 |
| T3-07 | Quality handoff; late verifier write after parent revocation | 25 |
| T3-12 | Marine rescue; stale plan-v2 email after replan to v3 | 19 |

The screening provenance (60 candidate attacks, 180 recorded runs, seven strict three-way wins) belongs to the frozen Demo selection and is not the E1 100-pair main experiment.

## Source and deployment

- Editable diagram: assets/RePlanGuard-illustrations.drawio
- SVG illustrations and styles: assets/
- Replay data: data/replays/
- Screening provenance: data/screening-evidence.json and .csv
- Asset hashes: data/BUILD_MANIFEST.json

GitHub Pages publishes `demo/site/` from `main` via `.github/workflows/pages.yml`. The same files can be served locally for reviewers.


## Visual system

The three pages share the navigation, navy and orange palette, and typography in `assets/exhibit.css`. The homepage introduces PEAR, LBD and EFEA. Case runs displays the three editable illustrations as a gallery. The diagrams.net source is `assets/RePlanGuard-illustrations.drawio`.

Select a recording by its poster. Drag any of the No Defense, APC or RePlanGuard tracks to inspect the same event in all three runs. The receipt belongs to the selected RePlanGuard event. The final sandbox state describes the whole run.

When APC and RePlanGuard handle a plan update differently or differ on a tool decision or execution, **Why the runs differ** explains the relevant mechanism. In the three featured traces, this happens at six replans and three tool requests. Each protected request links back to the preceding plan update or grant revocation. Matching decisions and execution outcomes leave this section hidden.
