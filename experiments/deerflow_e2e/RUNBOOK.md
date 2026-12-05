# Native DeerFlow evaluation

The [reproduction guide](../../REPRODUCE.md) documents the pinned DeerFlow version, host environment, and budget settings for E3. This directory contains the model client and its configuration. The [native runner](../e4_native/) invokes the integration through the repository's `run.py` entry point.

To recompute metrics from the [270 recorded cells](../../results/e3/), run the following command from the repository root. It uses the published records and requires no provider key.

```sh
python run.py report
```
