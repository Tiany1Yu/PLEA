"""pytest configuration: make the agent/ root importable (replanguard,
adapters, experiments live side by side per the frozen code layout)."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
