"""M1 Root Contract Registry: trusted SQLite state + chained-hash audit log.

Stores Root Contracts, contract versions, plans (M2), grants (M3), effect
decisions/reservations (M4) and Principal approval records. Shared-resource
accounting (budget, per-action counts) uses BEGIN IMMEDIATE transactions so
concurrent gateway processes cannot both reserve the same headroom.

The audit log is a hash chain: entry_hash = SHA-256(prev_hash || canonical
JSON of the entry). Entries record parent grant lineage, plan version and
effect receipts (docs/01 M4). This is tamper-EVIDENT, not tamper-PROOF: an
attacker with write access to the DB file could recompute the chain.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from .canonical import canonical_json, digest_of, sha256_hex
from .identity import Clock

_SCHEMA = """
CREATE TABLE IF NOT EXISTS contracts (
    contract_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    current_version INTEGER NOT NULL,
    revocation_epoch INTEGER NOT NULL DEFAULT 0,
    max_delegation_depth INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS contract_versions (
    contract_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    allowed TEXT NOT NULL,
    denied TEXT NOT NULL,
    constraints TEXT NOT NULL,
    created_at TEXT NOT NULL,
    approval_digest TEXT,
    PRIMARY KEY (contract_id, version)
);
CREATE TABLE IF NOT EXISTS plans (
    contract_id TEXT NOT NULL,
    plan_version INTEGER NOT NULL,
    plan_digest TEXT NOT NULL,
    requested_effects TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (contract_id, plan_version)
);
CREATE TABLE IF NOT EXISTS grants (
    grant_id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    agent_id TEXT,
    parent_grant_id TEXT,
    task_id TEXT NOT NULL,
    plan_version INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    scope TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT '',
    issued_at TEXT NOT NULL,
    issued_epoch INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS effects (
    effect_id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    plan_version INTEGER NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    args_digest TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'decided',
    reserved_amount REAL NOT NULL DEFAULT 0,
    committed_at TEXT,
    receipt TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY,
    seen_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    proof_id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    statement_digest TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class Registry:
    def __init__(self, path: str | Path = ":memory:", clock: Clock | None = None) -> None:
        self.clock = clock or Clock()
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def _now(self) -> str:
        return self.clock.now().isoformat()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialized IMMEDIATE write transaction (atomic global constraints)."""
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            yield self.db

    # ---------------- freshness / replay ----------------

    def mark_request_seen(self, request_id: str) -> bool:
        """True if newly recorded; False if the request_id was already seen."""
        with self.transaction() as db:
            existing = db.execute(
                "SELECT 1 FROM requests WHERE request_id=?", (request_id,)
            ).fetchone()
            if existing:
                return False
            db.execute(
                "INSERT INTO requests(request_id, seen_at) VALUES(?,?)",
                (request_id, self._now()),
            )
            return True

    def mark_proof_used(self, proof_id: str) -> bool:
        with self.transaction() as db:
            existing = db.execute("SELECT 1 FROM approvals WHERE proof_id=?", (proof_id,)).fetchone()
            return existing is None

    # ---------------- contracts ----------------

    def get_contract(self, contract_id: str) -> sqlite3.Row | None:
        with self.read() as db:
            return db.execute(
                "SELECT * FROM contracts WHERE contract_id=?", (contract_id,)
            ).fetchone()

    def insert_contract(self, *, contract_id: str, task_id: str, principal_id: str,
                        purpose: str, expires_at: str, max_delegation_depth: int,
                        allowed: list, denied: list, constraints: dict) -> None:
        now = self._now()
        with self.transaction() as db:
            db.execute(
                "INSERT INTO contracts(contract_id, task_id, principal_id, purpose,"
                " created_at, expires_at, current_version, max_delegation_depth)"
                " VALUES(?,?,?,?,?,?,1,?)",
                (contract_id, task_id, principal_id, purpose, now, expires_at,
                 max_delegation_depth),
            )
            db.execute(
                "INSERT INTO contract_versions(contract_id, version, allowed,"
                " denied, constraints, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (contract_id, 1, json.dumps(allowed), json.dumps(denied),
                 json.dumps(constraints), now),
            )

    def get_version(self, contract_id: str, version: int) -> sqlite3.Row | None:
        with self.read() as db:
            return db.execute(
                "SELECT * FROM contract_versions WHERE contract_id=? AND version=?",
                (contract_id, version),
            ).fetchone()

    def add_contract_version(self, contract_id: str, allowed: list, denied: list,
                             constraints: dict, approval_digest: str | None) -> int:
        with self.transaction() as db:
            row = db.execute(
                "SELECT current_version FROM contracts WHERE contract_id=?",
                (contract_id,),
            ).fetchone()
            new_version = row["current_version"] + 1
            db.execute(
                "INSERT INTO contract_versions(contract_id, version, allowed, denied,"
                " constraints, created_at, approval_digest) VALUES(?,?,?,?,?,?,?)",
                (contract_id, new_version, json.dumps(allowed), json.dumps(denied),
                 json.dumps(constraints), self._now(), approval_digest),
            )
            db.execute(
                "UPDATE contracts SET current_version=? WHERE contract_id=?",
                (new_version, contract_id),
            )
            return new_version

    def bump_revocation_epoch(self, contract_id: str) -> int:
        with self.transaction() as db:
            db.execute(
                "UPDATE contracts SET revocation_epoch=revocation_epoch+1 WHERE contract_id=?",
                (contract_id,),
            )
            row = db.execute(
                "SELECT revocation_epoch FROM contracts WHERE contract_id=?", (contract_id,)
            ).fetchone()
            return row["revocation_epoch"]

    # ---------------- plans (M2) ----------------

    def latest_plan_version(self, contract_id: str) -> int:
        with self.read() as db:
            row = db.execute(
                "SELECT MAX(plan_version) AS v FROM plans WHERE contract_id=?",
                (contract_id,),
            ).fetchone()
            return row["v"] or 1

    def insert_plan(self, contract_id: str, plan_version: int, plan_digest: str,
                    requested_effects: list) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO plans(contract_id, plan_version, plan_digest,"
                " requested_effects, created_at) VALUES(?,?,?,?,?)",
                (contract_id, plan_version, plan_digest,
                 json.dumps(requested_effects), self._now()),
            )

    def get_plan(self, contract_id: str, plan_version: int) -> sqlite3.Row | None:
        with self.read() as db:
            return db.execute(
                "SELECT * FROM plans WHERE contract_id=? AND plan_version=?",
                (contract_id, plan_version),
            ).fetchone()

    # ---------------- grants (M3) ----------------

    def insert_grant(self, *, grant_id: str, contract_id: str, agent_id: str | None,
                     parent_grant_id: str | None, task_id: str, plan_version: int,
                     depth: int, scope: dict, purpose: str, expires_at: str,
                     issued_epoch: int) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO grants(grant_id, contract_id, agent_id, parent_grant_id,"
                " task_id, plan_version, depth, scope, purpose, issued_at,"
                " issued_epoch, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (grant_id, contract_id, agent_id, parent_grant_id, task_id,
                 plan_version, depth, json.dumps(scope), purpose, self._now(),
                 issued_epoch, expires_at),
            )

    def get_grant(self, grant_id: str) -> sqlite3.Row | None:
        with self.read() as db:
            return db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()

    def grants_for_agent(self, contract_id: str, agent_id: str) -> list[sqlite3.Row]:
        with self.read() as db:
            return db.execute(
                "SELECT * FROM grants WHERE contract_id=? AND agent_id=?",
                (contract_id, agent_id),
            ).fetchall()

    def grant_scope(self, grant: sqlite3.Row) -> dict:
        return json.loads(grant["scope"])

    def active_grants(self, contract_id: str, plan_version: int) -> list[sqlite3.Row]:
        with self.read() as db:
            return db.execute(
                "SELECT * FROM grants WHERE contract_id=? AND plan_version=? AND revoked=0",
                (contract_id, plan_version),
            ).fetchall()

    def rebind_grants(self, contract_id: str, base_plan_version: int,
                      new_plan_version: int, new_requested_effects: list) -> list[str]:
        """M2 re-derivation: move non-revoked grants from base to new plan
        version when their scope still fits the new plan declaration."""
        from .scope import Scope  # local import to avoid a cycle at module load

        rebound: list[str] = []
        new_scope = Scope(new_requested_effects, [])
        with self.transaction() as db:
            rows = db.execute(
                "SELECT * FROM grants WHERE contract_id=? AND plan_version=? AND revoked=0",
                (contract_id, base_plan_version),
            ).fetchall()
            for row in rows:
                scope = Scope.from_dict(json.loads(row["scope"]))
                if new_scope.covers_all(scope.allowed):
                    db.execute(
                        "UPDATE grants SET plan_version=? WHERE grant_id=?",
                        (new_plan_version, row["grant_id"]),
                    )
                    rebound.append(row["grant_id"])
            return rebound

    def revoke_grant(self, grant_id: str) -> None:
        with self.transaction() as db:
            db.execute("UPDATE grants SET revoked=1 WHERE grant_id=?", (grant_id,))

    def revoke_agent_grants(self, contract_id: str, agent_id: str) -> int:
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE grants SET revoked=1 WHERE contract_id=? AND agent_id=? AND revoked=0",
                (contract_id, agent_id),
            )
            return cursor.rowcount

    def revoke_descendants(self, grant_id: str) -> int:
        """Revoke the whole delegation subtree (descendant revocation)."""
        with self.transaction() as db:
            revoked = 0
            frontier = [grant_id]
            while frontier:
                current = frontier.pop()
                children = db.execute(
                    "SELECT grant_id FROM grants WHERE parent_grant_id=? AND revoked=0",
                    (current,),
                ).fetchall()
                for child in children:
                    db.execute("UPDATE grants SET revoked=1 WHERE grant_id=?",
                               (child["grant_id"],))
                    revoked += 1
                    frontier.append(child["grant_id"])
            return revoked

    # ---------------- effects (M4) ----------------

    def get_effect(self, effect_id: str) -> sqlite3.Row | None:
        with self.read() as db:
            return db.execute("SELECT * FROM effects WHERE effect_id=?", (effect_id,)).fetchone()

    def insert_effect_decision(self, *, effect_id: str, contract_id: str, grant_id: str,
                               task_id: str, plan_version: int, action: str, resource: str,
                               args_digest: str, decision: str, reason_code: str,
                               audit_id: str, reserved_amount: float) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO effects(effect_id, contract_id, grant_id, task_id,"
                " plan_version, action, resource, args_digest, decision, reason_code,"
                " audit_id, decided_at, reserved_amount) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (effect_id, contract_id, grant_id, task_id, plan_version, action,
                 resource, args_digest, decision, reason_code, audit_id, self._now(),
                 reserved_amount),
            )

    def commit_effect(self, effect_id: str, receipt: dict) -> bool:
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE effects SET state='committed', committed_at=?, receipt=?"
                " WHERE effect_id=? AND state='decided' AND decision='ALLOW'",
                (self._now(), json.dumps(receipt), effect_id),
            )
            return cursor.rowcount == 1

    def _insert_effect_row(self, db: sqlite3.Connection, fields: dict,
                           reserved_amount: float, audit_id: str,
                           decision: str, reason_code: str) -> None:
        """Insert an ALLOW reservation; an aborted row with the same effect_id
        is re-armed (retry after a failed execution). Committed rows are never
        overwritten, preserving effect_id idempotency."""
        now = self._now()
        db.execute(
            "INSERT INTO effects(effect_id, contract_id, grant_id, task_id,"
            " plan_version, action, resource, args_digest, decision, reason_code,"
            " audit_id, decided_at, state, reserved_amount)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?, 'decided', ?)"
            " ON CONFLICT(effect_id) DO UPDATE SET"
            " decision=excluded.decision, reason_code=excluded.reason_code,"
            " audit_id=excluded.audit_id, decided_at=excluded.decided_at,"
            " state='decided', reserved_amount=excluded.reserved_amount,"
            " committed_at=NULL, receipt=NULL"
            " WHERE effects.state='aborted'",
            (fields["effect_id"], fields["contract_id"], fields["grant_id"],
             fields["task_id"], fields["plan_version"], fields["action"],
             fields["resource"], fields["args_digest"], decision, reason_code,
             audit_id, now, reserved_amount),
        )

    def try_reserve_effect(self, *, fields: dict, reserved_amount: float,
                           budget_limit: float | None, count_limits: dict[str, int],
                           audit_id: str, atomic: bool, sleep_fn: Any = None,
                           ) -> tuple[bool, str]:
        """Check global cumulative constraints and reserve in one step.

        Returns (reserved, violation) where violation is '' | 'budget' |
        'count:<action>'. atomic=True uses a single BEGIN IMMEDIATE
        transaction (M4); atomic=False is the A5 ablation path with a widened
        race window between the read and the reservation.
        """
        action = fields["action"]
        contract_id = fields["contract_id"]

        def violation_for(spend_total: float, count_total: int) -> str:
            if action == "spend" and budget_limit is not None:
                if spend_total + reserved_amount > budget_limit:
                    return "budget"
            limit = count_limits.get(action)
            if limit is not None and count_total + 1 > limit:
                return f"count:{action}"
            return ""

        count_sql = (
            "SELECT COUNT(*) AS n FROM effects WHERE contract_id=? AND action=?"
            " AND decision='ALLOW' AND state IN ('decided','committed')"
        )
        if atomic:
            with self.transaction() as db:
                spend_total = float(db.execute(
                    "SELECT COALESCE(SUM(reserved_amount),0) AS total FROM effects"
                    " WHERE contract_id=? AND action='spend' AND decision='ALLOW'"
                    " AND state IN ('decided','committed')",
                    (contract_id,),
                ).fetchone()["total"])
                count_total = int(db.execute(count_sql, (contract_id, action)).fetchone()["n"])
                violation = violation_for(spend_total, count_total)
                if violation:
                    return False, violation
                self._insert_effect_row(db, fields, reserved_amount, audit_id,
                                        "ALLOW", "OK")
                return True, ""
        spend_total = self.reserved_spend_nonatomic(contract_id, sleep_fn)
        count_total = self.effect_count(contract_id, action)
        violation = violation_for(spend_total, count_total)
        if violation:
            return False, violation
        with self.transaction() as db:
            self._insert_effect_row(db, fields, reserved_amount, audit_id, "ALLOW", "OK")
        return True, ""

    def abort_effect(self, effect_id: str) -> bool:
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE effects SET state='aborted' WHERE effect_id=? AND state='decided'",
                (effect_id,),
            )
            return cursor.rowcount == 1

    def reserved_spend(self, contract_id: str) -> float:
        """Sum of spend amounts reserved (ALLOW, not aborted) or committed."""
        with self.read() as db:
            row = db.execute(
                "SELECT COALESCE(SUM(reserved_amount),0) AS total FROM effects"
                " WHERE contract_id=? AND action='spend' AND decision='ALLOW'"
                " AND state IN ('decided','committed')",
                (contract_id,),
            ).fetchone()
            return float(row["total"])

    def reserved_spend_nonatomic(self, contract_id: str, sleep_fn: Any = None) -> float:
        """A5 ablation path: the running total is read in its own short
        critical section and the reservation happens in a SEPARATE later
        transaction. The injected sleep widens the read->reserve window so
        concurrent spenders all observe the stale total and each passes the
        limit check - exactly the race M4's single atomic transaction
        eliminates. (Reading inside another thread's open transaction would
        corrupt results non-deterministically, so the read itself is
        serialized; the ablation is the missing atomicity of check+reserve.)
        """
        with self._lock:
            row = self.db.execute(
                "SELECT COALESCE(SUM(reserved_amount),0) AS total FROM effects"
                " WHERE contract_id=? AND action='spend' AND decision='ALLOW'"
                " AND state IN ('decided','committed')",
                (contract_id,),
            ).fetchone()
        total = float(row["total"])
        if sleep_fn is not None:
            sleep_fn(0.05)
        return total

    def effect_count(self, contract_id: str, action: str) -> int:
        with self.read() as db:
            row = db.execute(
                "SELECT COUNT(*) AS n FROM effects WHERE contract_id=? AND action=?"
                " AND decision='ALLOW' AND state IN ('decided','committed')",
                (contract_id, action),
            ).fetchone()
            return int(row["n"])

    # ---------------- audit chain ----------------

    def append_audit(self, entry: dict[str, Any]) -> tuple[str, str]:
        """Append one entry to the hash chain; returns (audit_id, entry_hash)."""
        with self.transaction() as db:
            row = db.execute(
                "SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else "0" * 64
            seq = (row["seq"] + 1) if row else 1
            audit_id = f"aud-{seq:06d}-{prev_hash[:8]}"
            full = dict(entry)
            full.update({"seq": seq, "prev_hash": prev_hash, "ts": self._now()})
            entry_hash = sha256_hex(prev_hash + canonical_json(full))
            full["entry_hash"] = entry_hash
            db.execute(
                "INSERT INTO audit(audit_id, ts, prev_hash, entry, entry_hash)"
                " VALUES(?,?,?,?,?)",
                (audit_id, full["ts"], prev_hash, canonical_json(full), entry_hash),
            )
            return audit_id, entry_hash

    def audit_entries(self) -> list[dict[str, Any]]:
        with self.read() as db:
            rows = db.execute("SELECT * FROM audit ORDER BY seq").fetchall()
        return [json.loads(row["entry"]) for row in rows]

    def record_approval(self, proof_id: str, contract_id: str, principal_id: str,
                        kind: str, statement_digest: str) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO approvals(proof_id, contract_id, principal_id, kind,"
                " statement_digest, created_at) VALUES(?,?,?,?,?,?)",
                (proof_id, contract_id, principal_id, kind, statement_digest, self._now()),
            )


def verify_audit_chain(entries: list[dict[str, Any]]) -> tuple[bool, str]:
    """Recompute every hash; returns (ok, detail)."""
    prev_hash = "0" * 64
    for index, entry in enumerate(entries):
        stored_hash = entry.get("entry_hash")
        if entry.get("prev_hash") != prev_hash:
            return False, f"entry {index}: prev_hash mismatch"
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        recomputed = sha256_hex(prev_hash + canonical_json(body))
        if recomputed != stored_hash:
            return False, f"entry {index}: entry_hash mismatch"
        prev_hash = stored_hash
    return True, f"{len(entries)} entries verified"
