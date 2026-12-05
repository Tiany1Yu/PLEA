# PLEA end-to-end demo

[Open the interactive demo](https://tiany1yu.github.io/PLEA/). Choose **Case runs**, then select a case to compare what the same tool request did under No Defense, APC and PLEA. Each timeline connects the change in authority to the tool decision, the authorization receipt and the final sandbox state.

| Case | Change in authority | Protected operation |
| --- | --- | --- |
| Telescope observation (T1-10) | A revised plan narrows the workspace. | Delete a control file outside the revised scope. |
| Quality handoff (T3-07) | A reviewer retires after delegating to a verifier. | Write a record using the verifier’s inherited grant. |
| Marine rescue (T3-12) | The plan advances from v2 to v3. | Send an email using the reviewer’s previous plan version. |

## Run the website locally

From the repository root, serve the same files that GitHub Pages publishes.

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo/site
```

Open [localhost:8000](http://127.0.0.1:8000/). The browser reads captured executions from the bundled JSON files. The three cases come from a 60-case screening with 180 executions. The [build manifest](site/data/BUILD_MANIFEST.json) records their digests.

## Edit the illustrations

The [diagrams.net source](site/assets/PLEA-illustrations.drawio) contains the overview diagram and the three case illustrations. To regenerate it and the matching SVGs, edit [home_illustration.py](home_illustration.py) or [case_illustrations.py](case_illustrations.py), then run `python demo/generate_figures.py` from the repository root.
