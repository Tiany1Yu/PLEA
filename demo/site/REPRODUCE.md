# Reproduce the PLEA web replay

From the repository root, serve the website and its captured events together.

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory demo/site
```

Open [the local site](http://127.0.0.1:8000/), choose **Case runs**, then select a case. The browser loads the same traces as the [published demo](https://tiany1yu.github.io/PLEA/).

## Inspect an event

Each case opens at the protected tool request. For the quality handoff, open the [reviewer’s grant revocation](replay.html?run=T3-07-attack&step=25) and advance one step to the [verifier’s late write](replay.html?run=T3-07-attack&step=26). The three tracks show the same request. The receipt gives PLEA’s reason for its decision.

Use `&at=start` to open a case at its first event, or `&step=<sequence number>` to share a particular event.

## Trace provenance

The three featured cases come from 60 candidate attacks run under three configurations. Seven met the screening criteria. The main E1 evaluation uses a separate 100-pair corpus. The [build manifest](data/BUILD_MANIFEST.json) records SHA-256 digests for the three traces and the screening evidence.
