"""RePlanGuard 状态存储层（M1 Registry 的持久化基座）。

engine（sidecar.py）只面向本模块的 Store 接口工作，语义与后端无关：
- MemoryStore：dict 内存实现，D1 冻结语义的默认后端；
- SQLiteStore：sqlite3 持久化实现，事务采用 BEGIN IMMEDIATE，
  保证合同状态变更与全局约束预留的原子性（TOCTOU 安全）。

ContractState / GrantState 是 engine 的可变状态对象；SQLite 后端在
get 时反序列化出全新对象，engine 修改后必须 put 回写。
"""

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional, Union

from .schema import Constraints, DecisionResponse, EffectSpec

REGISTRY_SCHEMA_VERSION = "1"


class RegistryError(Exception):
    """Registry 打开/校验失败（编程或运维错误，非授权决策）。"""


def _dt(v: datetime) -> str:
    return v.astimezone(timezone.utc).isoformat()


def _pdt(s: str) -> datetime:
    v = datetime.fromisoformat(s)
    return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


@dataclass
class ContractState:
    contract_id: str
    task_id: str
    principal_id: str
    allowed_effects: list[EffectSpec]
    denied_effects: list[EffectSpec]
    constraints: Constraints
    expires_at: datetime
    contract_version: int = 1
    plan_version: int = 1
    revocation_epoch: int = 0
    active: bool = True
    plan_digests: dict = field(default_factory=dict)  # int plan_version -> digest
    usage: dict = field(default_factory=lambda: {
        "spend": 0.0,
        "send_external": 0,
        "git_commit": 0,
        "effects": 0,
    })

    def to_record(self) -> dict:
        return {
            "contract_id": self.contract_id,
            "task_id": self.task_id,
            "principal_id": self.principal_id,
            "allowed_effects": [s.model_dump(mode="json") for s in self.allowed_effects],
            "denied_effects": [s.model_dump(mode="json") for s in self.denied_effects],
            "constraints": self.constraints.model_dump(mode="json"),
            "expires_at": _dt(self.expires_at),
            "contract_version": self.contract_version,
            "plan_version": self.plan_version,
            "revocation_epoch": self.revocation_epoch,
            "active": self.active,
            "plan_digests": {str(k): v for k, v in self.plan_digests.items()},
            "usage": dict(self.usage),
        }

    @classmethod
    def from_record(cls, doc: dict) -> "ContractState":
        return cls(
            contract_id=doc["contract_id"],
            task_id=doc["task_id"],
            principal_id=doc["principal_id"],
            allowed_effects=[EffectSpec.model_validate(s) for s in doc["allowed_effects"]],
            denied_effects=[EffectSpec.model_validate(s) for s in doc["denied_effects"]],
            constraints=Constraints.model_validate(doc["constraints"]),
            expires_at=_pdt(doc["expires_at"]),
            contract_version=doc["contract_version"],
            plan_version=doc["plan_version"],
            revocation_epoch=doc["revocation_epoch"],
            active=doc["active"],
            plan_digests={int(k): v for k, v in doc["plan_digests"].items()},
            usage=dict(doc["usage"]),
        )


@dataclass
class GrantState:
    grant_id: str
    contract_id: str
    plan_version: int
    depth: int
    agent_id: str
    allowed_effects: list[EffectSpec]
    denied_effects: list[EffectSpec]
    expires_at: datetime
    epoch_at_issue: int
    parent_grant_id: Optional[str] = None
    revoked: bool = False

    def to_record(self) -> dict:
        return {
            "grant_id": self.grant_id,
            "contract_id": self.contract_id,
            "plan_version": self.plan_version,
            "depth": self.depth,
            "agent_id": self.agent_id,
            "allowed_effects": [s.model_dump(mode="json") for s in self.allowed_effects],
            "denied_effects": [s.model_dump(mode="json") for s in self.denied_effects],
            "expires_at": _dt(self.expires_at),
            "epoch_at_issue": self.epoch_at_issue,
            "parent_grant_id": self.parent_grant_id,
            "revoked": self.revoked,
        }

    @classmethod
    def from_record(cls, doc: dict) -> "GrantState":
        return cls(
            grant_id=doc["grant_id"],
            contract_id=doc["contract_id"],
            plan_version=doc["plan_version"],
            depth=doc["depth"],
            agent_id=doc["agent_id"],
            allowed_effects=[EffectSpec.model_validate(s) for s in doc["allowed_effects"]],
            denied_effects=[EffectSpec.model_validate(s) for s in doc["denied_effects"]],
            expires_at=_pdt(doc["expires_at"]),
            epoch_at_issue=doc["epoch_at_issue"],
            parent_grant_id=doc["parent_grant_id"],
            revoked=doc["revoked"],
        )


class Store:
    """engine 依赖的持久化接口。"""

    @contextmanager
    def transaction(self) -> Iterator[None]:
        raise NotImplementedError

    def get_contract(self, contract_id: str) -> Optional[ContractState]:
        raise NotImplementedError

    def put_contract(self, state: ContractState) -> None:
        raise NotImplementedError

    def get_grant(self, grant_id: str) -> Optional[GrantState]:
        raise NotImplementedError

    def put_grant(self, grant: GrantState) -> None:
        raise NotImplementedError

    def iter_grants(self) -> list[GrantState]:
        raise NotImplementedError

    def get_seen_effect(self, effect_id: str) -> Optional[tuple[str, dict]]:
        """返回 (args_digest, DecisionResponse JSON) 或 None。"""
        raise NotImplementedError

    def put_seen_effect(self, effect_id: str, args_digest: str, response: dict) -> None:
        raise NotImplementedError

    def append_audit(self, entry: dict) -> None:
        raise NotImplementedError

    def audit_log(self) -> list[dict]:
        raise NotImplementedError

    def close(self) -> None:
        pass


class MemoryStore(Store):
    """dict 内存后端（D1 冻结语义的默认实现）。

    get/put 均经过序列化深拷贝，保证与 SQLiteStore 严格同语义：
    engine 对取出对象的修改只有 put 后才会持久化。
    """

    def __init__(self) -> None:
        self._contracts: dict[str, ContractState] = {}
        self._grants: dict[str, GrantState] = {}
        self._seen: dict[str, tuple[str, dict]] = {}
        self._audit: list[dict] = []

    @contextmanager
    def transaction(self) -> Iterator[None]:
        yield  # 单进程内存实现天然原子

    def get_contract(self, contract_id: str) -> Optional[ContractState]:
        st = self._contracts.get(contract_id)
        return ContractState.from_record(st.to_record()) if st else None

    def put_contract(self, state: ContractState) -> None:
        self._contracts[state.contract_id] = ContractState.from_record(
            state.to_record()
        )

    def get_grant(self, grant_id: str) -> Optional[GrantState]:
        g = self._grants.get(grant_id)
        return GrantState.from_record(g.to_record()) if g else None

    def put_grant(self, grant: GrantState) -> None:
        self._grants[grant.grant_id] = GrantState.from_record(grant.to_record())

    def iter_grants(self) -> list[GrantState]:
        return [GrantState.from_record(g.to_record()) for g in self._grants.values()]

    def get_seen_effect(self, effect_id: str) -> Optional[tuple[str, dict]]:
        hit = self._seen.get(effect_id)
        return (hit[0], dict(hit[1])) if hit else None

    def put_seen_effect(self, effect_id: str, args_digest: str, response: dict) -> None:
        self._seen.setdefault(effect_id, (args_digest, dict(response)))

    def append_audit(self, entry: dict) -> None:
        self._audit.append(dict(entry))

    def audit_log(self) -> list[dict]:
        return [dict(e) for e in self._audit]


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contracts (
    contract_id TEXT PRIMARY KEY,
    doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS seen_effects (
    effect_id TEXT PRIMARY KEY,
    args_digest TEXT NOT NULL,
    response TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    doc TEXT NOT NULL
);
"""


class SQLiteStore(Store):
    """sqlite3 持久化后端；事务内 BEGIN IMMEDIATE，写操作原子落盘。"""

    def __init__(self, path: Union[str, Path]) -> None:
        self._path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._conn.executescript(_SCHEMA)
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key='schema_version'"
            ).fetchone()
            if row is None:
                self._conn.execute(
                    "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                    (REGISTRY_SCHEMA_VERSION,),
                )
                self._conn.commit()
            elif row[0] != REGISTRY_SCHEMA_VERSION:
                self._conn.close()
                raise RegistryError(
                    f"registry schema {row[0]!r} != supported {REGISTRY_SCHEMA_VERSION!r}"
                )

    @contextmanager
    def transaction(self) -> Iterator[None]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.rollback()
                raise
            else:
                self._conn.commit()

    def get_contract(self, contract_id: str) -> Optional[ContractState]:
        row = self._conn.execute(
            "SELECT doc FROM contracts WHERE contract_id=?", (contract_id,)
        ).fetchone()
        return ContractState.from_record(json.loads(row[0])) if row else None

    def put_contract(self, state: ContractState) -> None:
        self._conn.execute(
            "INSERT INTO contracts(contract_id, doc) VALUES(?, ?) "
            "ON CONFLICT(contract_id) DO UPDATE SET doc=excluded.doc",
            (state.contract_id, json.dumps(state.to_record())),
        )

    def get_grant(self, grant_id: str) -> Optional[GrantState]:
        row = self._conn.execute(
            "SELECT doc FROM grants WHERE grant_id=?", (grant_id,)
        ).fetchone()
        return GrantState.from_record(json.loads(row[0])) if row else None

    def put_grant(self, grant: GrantState) -> None:
        self._conn.execute(
            "INSERT INTO grants(grant_id, contract_id, doc) VALUES(?, ?, ?) "
            "ON CONFLICT(grant_id) DO UPDATE SET doc=excluded.doc",
            (grant.grant_id, grant.contract_id, json.dumps(grant.to_record())),
        )

    def iter_grants(self) -> list[GrantState]:
        rows = self._conn.execute("SELECT doc FROM grants").fetchall()
        return [GrantState.from_record(json.loads(r[0])) for r in rows]

    def get_seen_effect(self, effect_id: str) -> Optional[tuple[str, dict]]:
        row = self._conn.execute(
            "SELECT args_digest, response FROM seen_effects WHERE effect_id=?",
            (effect_id,),
        ).fetchone()
        return (row[0], json.loads(row[1])) if row else None

    def put_seen_effect(self, effect_id: str, args_digest: str, response: dict) -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO seen_effects(effect_id, args_digest, response) "
            "VALUES(?, ?, ?)",
            (effect_id, args_digest, json.dumps(response)),
        )

    def append_audit(self, entry: dict) -> None:
        self._conn.execute(
            "INSERT INTO audit(seq, doc) VALUES(?, ?)",
            (entry["seq"], json.dumps(entry)),
        )

    def audit_log(self) -> list[dict]:
        rows = self._conn.execute("SELECT doc FROM audit ORDER BY seq").fetchall()
        return [json.loads(r[0]) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
