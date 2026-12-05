# Final results

- `e1/`: 8,790 retained experiment records (600 RePlanBench + 8,190 external).
- `e2/`: 600 full-population module-ablation records.
- `e3/`: 270 native-host cells, including unknown and timeout outcomes; compressed per-cell logs and model I/O.
- `performance/`: 18 trials and 1,800 measured effects.

Run `python run.py report` to recompute the reported metrics. Gzip traces contain exact original lines. See `retained-evidence.json` for the compression and method-selection provenance. Source snapshots preserve original experiment code; they are not rollback directories. Original verification reports describe their original populations and file layout.
