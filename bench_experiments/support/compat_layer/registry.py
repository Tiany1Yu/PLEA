"""M1：Root Authorization Contract Registry（SQLite 持久化入口）。

Registry 负责合同/版本/撤销 epoch/审批裁决记录的持久化存储；
授权语义由 sidecar.MockSidecar 引擎统一实现，本模块只负责打开
持久化后端并返回可裁决的 Sidecar 实例。
"""

from datetime import datetime
from pathlib import Path
from typing import Callable, Optional, Union

from .sidecar import MockSidecar
from .store import REGISTRY_SCHEMA_VERSION, RegistryError, SQLiteStore


def open_sidecar(
    db_path: Union[str, Path],
    trusted_principals: dict,
    clock: Optional[Callable[[], datetime]] = None,
) -> MockSidecar:
    """打开（或新建）SQLite Registry 并返回接入该存储的 Sidecar。

    同一 db_path 可反复 open：状态完整恢复（合同、grant、幂等缓存、
    审计链）。schema 版本不匹配时抛 RegistryError，不做静默降级。
    """
    store = SQLiteStore(db_path)
    return MockSidecar(trusted_principals, clock=clock, store=store)


__all__ = ["open_sidecar", "REGISTRY_SCHEMA_VERSION", "RegistryError"]
