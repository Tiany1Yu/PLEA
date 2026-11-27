"""Layer 符合性回归包：复核发现的 P0/P1 反例沉淀为可执行规格。

用例与 Sidecar 实现无关：通过 sidecar 工厂注入（内存/SQLite 双后端，
明日 zjx 的真 NLIP Layer 接入后以同一驱动器当场验收）。
"""

from .cases import CASES
from .run import run_cases

__all__ = ["CASES", "run_cases"]
