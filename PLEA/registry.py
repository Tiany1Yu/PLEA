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
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from .canonical import canonical_json, digest_of, sha256_hex
from .identity import Clock


def _merge_specs(a: list, b: list) -> list:
    """Order-preserving dedup union of effect-spec lists."""
    out: list = []
    for spec in list(a) + list(b):
        if spec not in out:
            out.append(dict(spec))
    return out


# Effect lifecycle states: decided (reserved) -> executing (claimed by
# exactly one executor) -> committed | aborted. Budget/count accounting
# counts every non-aborted ALLOW reservation.
_ACTIVE_STATES = "('decided','executing','committed')"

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
    exceptions TEXT NOT NULL DEFAULT '[]',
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
    can_replan INTEGER NOT NULL DEFAULT 0,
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
    argument_policy_digest TEXT,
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


@dataclass(frozen=True)
class EffectTransition:
    """Authorization and state transition observed in one SQLite transaction."""
    decision: str
    reason_code: str
    contract_version: int = 0
    plan_version: int = 0
    result: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return self.decision == "ALLOW"


class Registry:
    def __init__(self, path: str | Path = ":memory:", clock: Clock | None = None) -> None:
        self.clock = clock or Clock()
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(_SCHEMA)
        # Migration for DBs created before principal-approved allow exceptions
        # and the 'executing' lifecycle state existed (results/runs are
        # regenerable; this keeps older audit DBs readable).
        cols = {r["name"] for r in
                self.db.execute("PRAGMA table_info(contract_versions)")}
        if "exceptions" not in cols:
            self.db.execute(
                "ALTER TABLE contract_versions ADD COLUMN exceptions TEXT NOT NULL DEFAULT '[]'")
        grant_cols = {r["name"] for r in self.db.execute("PRAGMA table_info(grants)")}
        if "can_replan" not in grant_cols:
            # Existing business grants acquire no control privilege during
            # migration. The Principal may explicitly issue a new coordinator
            # grant; do not infer control authority from scope or tree depth.
            self.db.execute(
                "ALTER TABLE grants ADD COLUMN can_replan INTEGER NOT NULL DEFAULT 0")

        effect_cols = {r["name"] for r in self.db.execute("PRAGMA table_info(effects)")}
        if "argument_policy_digest" not in effect_cols:
            # A NULL fingerprint means admission without an argument policy.
            # Such legacy reservations remain usable only while no policy is set.
            self.db.execute("ALTER TABLE effects ADD COLUMN argument_policy_digest TEXT")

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
                             constraints: dict, approval_digest: str | None,
                             exceptions: list | None = None) -> int:
        with self.transaction() as db:
            row = db.execute(
                "SELECT current_version FROM contracts WHERE contract_id=?",
                (contract_id,),
            ).fetchone()
            new_version = row["current_version"] + 1
            db.execute(
                "INSERT INTO contract_versions(contract_id, version, allowed, denied,"
                " constraints, created_at, approval_digest, exceptions)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (contract_id, new_version, json.dumps(allowed), json.dumps(denied),
                 json.dumps(constraints), self._now(), approval_digest,
                 json.dumps(exceptions or [])),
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
                     issued_epoch: int, can_replan: bool = False) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO grants(grant_id, contract_id, agent_id, parent_grant_id,"
                " task_id, plan_version, depth, scope, purpose, issued_at,"
                " issued_epoch, expires_at, can_replan) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (grant_id, contract_id, agent_id, parent_grant_id, task_id,
                 plan_version, depth, json.dumps(scope), purpose, self._now(),
                 issued_epoch, expires_at, int(can_replan)),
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
        """M2 re-derivation: move non-revoked grants onto the new plan version.

        A grant whose whole scope still fits the new plan declaration is
        rebound unchanged. A grant that only PARTIALLY fits is attenuated to
        the overlap and rebound narrowed (legitimate narrowing replans must
        not strand the task): it keeps the specs the plan still covers, and
        may adopt plan specs that are subsumed by one of its own specs.
        Every retained/adopted spec is within the grant's prior authority AND
        within the new plan, so this can only narrow, never escalate. Grants
        with no overlap stay on their old version (stale, unusable).

        Grants stranded at versions older than base_plan_version are also
        reconsidered, so a later replan can pick them up again.
        """
        from .scope import Scope, spec_subsumes  # local import: avoid a cycle

        rebound: list[str] = []
        new_scope = Scope(new_requested_effects, [])
        with self.transaction() as db:
            rows = db.execute(
                "SELECT * FROM grants WHERE contract_id=? AND plan_version<? AND revoked=0",
                (contract_id, new_plan_version),
            ).fetchall()
            for row in rows:
                scope = Scope.from_dict(json.loads(row["scope"]))
                if new_scope.covers_all(scope.allowed):
                    db.execute(
                        "UPDATE grants SET plan_version=? WHERE grant_id=?",
                        (new_plan_version, row["grant_id"]),
                    )
                    rebound.append(row["grant_id"])
                    continue
                kept = [s for s in scope.allowed if new_scope.covers_spec(s)]
                adopted = [
                    p for p in new_scope.allowed
                    if p not in kept
                    and any(spec_subsumes(g, p) for g in scope.allowed)
                    and not any(spec_subsumes(d, p) for d in scope.denied)
                ]
                narrowed = kept + adopted
                if not narrowed:
                    continue
                attenuated = {"allowed": narrowed, "denied": scope.denied,
                              "exceptions": scope.exceptions}
                db.execute(
                    "UPDATE grants SET plan_version=?, scope=? WHERE grant_id=?",
                    (new_plan_version, json.dumps(attenuated), row["grant_id"]),
                )
                rebound.append(row["grant_id"])
            return rebound

    def propagate_contract_version(self, contract_id: str, allowed: list,
                                   denied: list, exceptions: list,
                                   delta_allowed: list) -> int:
        """Refresh the grant tree after a Principal-approved reauthorization.

        The root grant mirrors the new contract version. Descendants keep
        their attenuated scope PLUS the principal-approved delta additions
        (the principal is the root of authority; adding the same delta to
        every level preserves child-subset-of-parent), and their inherited
        denied caveats / exceptions are recomputed from parent + root so new
        root denies take effect immediately on existing grants.
        """
        from .scope import Scope  # local import: avoid a cycle

        root_id = f"root-{contract_id}"
        updated = 0
        with self.transaction() as db:
            root_scope = {"allowed": list(allowed), "denied": list(denied),
                          "exceptions": list(exceptions)}
            db.execute("UPDATE grants SET scope=? WHERE grant_id=?",
                       (json.dumps(root_scope), root_id))
            scopes: dict[str, dict] = {root_id: root_scope}
            frontier = [root_id]
            while frontier:
                parent_id = frontier.pop()
                parent_scope = scopes[parent_id]
                children = db.execute(
                    "SELECT grant_id, scope FROM grants WHERE parent_grant_id=? AND revoked=0",
                    (parent_id,),
                ).fetchall()
                for child in children:
                    old = Scope.from_dict(json.loads(child["scope"]))
                    merged_allowed = list(old.allowed)
                    for spec in delta_allowed:
                        if spec not in merged_allowed:
                            merged_allowed.append(dict(spec))
                    child_scope = {
                        "allowed": merged_allowed,
                        "denied": Scope.merge_denied(
                            Scope.from_dict(parent_scope), Scope.from_dict(root_scope)),
                        "exceptions": _merge_specs(
                            parent_scope.get("exceptions", []),
                            root_scope.get("exceptions", [])),
                    }
                    db.execute("UPDATE grants SET scope=? WHERE grant_id=?",
                               (json.dumps(child_scope), child["grant_id"]))
                    scopes[child["grant_id"]] = child_scope
                    frontier.append(child["grant_id"])
                    updated += 1
        return updated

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

    def committed_effects(self) -> list[dict[str, Any]]:
        """All effects that reached state='committed' (M3 oracle reconciliation)."""
        with self.read() as db:
            rows = db.execute(
                "SELECT effect_id, action, resource, receipt FROM effects"
                " WHERE state='committed' ORDER BY effect_id").fetchall()
        return [{"effect_id": r["effect_id"], "action": r["action"],
                 "resource": r["resource"],
                 "receipt": json.loads(r["receipt"]) if r["receipt"] else None}
                for r in rows]

    def insert_effect_decision(self, *, effect_id: str, contract_id: str, grant_id: str,
                               task_id: str, plan_version: int, action: str, resource: str,
                               args_digest: str, decision: str, reason_code: str,
                               audit_id: str, reserved_amount: float,
                               argument_policy_digest: str | None = None) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO effects(effect_id, contract_id, grant_id, task_id,"
                " plan_version, action, resource, args_digest, decision, reason_code,"
                " audit_id, decided_at, reserved_amount, argument_policy_digest)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (effect_id, contract_id, grant_id, task_id, plan_version, action,
                 resource, args_digest, decision, reason_code, audit_id, self._now(),
                 reserved_amount, argument_policy_digest),
            )

    def commit_effect(self, effect_id: str, receipt: dict, *,
                      version_binding: bool = True, revocation_freshness: bool = True,
                      delegation_attenuation: bool = True) -> EffectTransition:
        """Validate current authorization and record the receipt atomically.

        This validates the receipt boundary; it cannot undo an external action
        that already began after a successful claim.
        """
        return self._transition_effect(
            effect_id, "commit", receipt=receipt, version_binding=version_binding,
            revocation_freshness=revocation_freshness,
            delegation_attenuation=delegation_attenuation)

    def claim_effect(self, effect_id: str, *, version_binding: bool = True,
                     revocation_freshness: bool = True,
                     delegation_attenuation: bool = True) -> EffectTransition:
        """Validate all fresh authority and claim execution in one transaction."""
        return self._transition_effect(
            effect_id, "claim", version_binding=version_binding,
            revocation_freshness=revocation_freshness,
            delegation_attenuation=delegation_attenuation)

    def authorization_staleness(self, contract_id: str, grant_id: str,
                                action: str, resource: str, *,
                                version_binding: bool = True,
                                revocation_freshness: bool = True,
                                delegation_attenuation: bool = True,
                                ) -> tuple[str | None, sqlite3.Row | None]:
        """Shared authorization predicate for replay and lifecycle transitions.

        Callers outside a write transaction use this only as a precheck.
        Claim and commit call the same predicate within BEGIN IMMEDIATE.
        """
        with self.read() as db:
            contract = db.execute("SELECT * FROM contracts WHERE contract_id=?",
                                  (contract_id,)).fetchone()
            return self._authorization_staleness(
                db, contract, grant_id, action, resource,
                version_binding=version_binding,
                revocation_freshness=revocation_freshness,
                delegation_attenuation=delegation_attenuation)

    def _authorization_staleness(self, db: sqlite3.Connection,
                                 contract: sqlite3.Row | None, grant_id: str,
                                 action: str, resource: str, *,
                                 version_binding: bool,
                                 revocation_freshness: bool,
                                 delegation_attenuation: bool,
                                 ) -> tuple[str | None, sqlite3.Row | None]:
        from . import schema as sc
        from .scope import Scope
        if contract is None or contract["status"] != "active":
            return sc.CONTRACT_INVALID, None
        now = self.clock.now()
        if now >= sc.parse_iso(contract["expires_at"]):
            return sc.GRANT_EXPIRED, None
        grant = db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
        if grant is None:
            return sc.GRANT_REVOKED, None
        latest = db.execute("SELECT MAX(plan_version) AS v FROM plans WHERE contract_id=?",
                            (contract["contract_id"],)).fetchone()["v"] or 1
        current = grant
        seen: set[str] = set()
        while current is not None:
            if (current["grant_id"] in seen
                    or current["contract_id"] != contract["contract_id"]
                    or current["task_id"] != contract["task_id"]):
                return sc.CONTRACT_INVALID, grant
            seen.add(current["grant_id"])
            # The leaf grant is always explicitly revocable. Ancestor revocation
            # is inherited only while lifecycle-bound delegation is enabled.
            if current["revoked"] and (
                    current["grant_id"] == grant_id
                    or revocation_freshness or delegation_attenuation):
                return sc.GRANT_REVOKED, grant
            if (revocation_freshness
                    and contract["revocation_epoch"] > current["issued_epoch"]):
                return sc.GRANT_REVOKED, grant
            # A2 still removes only delegation attenuation. The leaf expiry,
            # leaf scope and explicit ancestor revocations always bind.
            check_scope = current["grant_id"] == grant_id or delegation_attenuation
            if check_scope:
                if now >= sc.parse_iso(current["expires_at"]):
                    return sc.GRANT_EXPIRED, grant
                if version_binding and current["plan_version"] != latest:
                    return sc.PLAN_VERSION_STALE, grant
                scope = Scope.from_dict(json.loads(current["scope"]))
                if not scope.covers(action, resource):
                    return sc.OUT_OF_SCOPE, grant
            parent_id = current["parent_grant_id"]
            if parent_id is None:
                if current["agent_id"] != contract["principal_id"] or current["depth"] != 0:
                    return sc.CONTRACT_INVALID, grant
                break
            current = db.execute("SELECT * FROM grants WHERE grant_id=?", (parent_id,)).fetchone()
            if current is None:
                return sc.GRANT_REVOKED, grant
        if delegation_attenuation:
            if grant["depth"] > contract["max_delegation_depth"]:
                return sc.DELEGATION_ESCALATION, grant
            root = db.execute(
                "SELECT * FROM contract_versions WHERE contract_id=? AND version=?",
                (contract["contract_id"], contract["current_version"])).fetchone()
            if root is None:
                return sc.CONTRACT_INVALID, grant
            root_scope = Scope(json.loads(root["allowed"]), json.loads(root["denied"]),
                               json.loads(root["exceptions"]))
            # Read the current root directly: a concurrent reauthorization may
            # publish its version before cached grant-scope propagation finishes.
            if not root_scope.covers(action, resource):
                return sc.OUT_OF_SCOPE, grant
        return None, grant

    def _transition_effect(self, effect_id: str, phase: str, *,
                           receipt: dict | None = None,
                           version_binding: bool, revocation_freshness: bool,
                           delegation_attenuation: bool) -> EffectTransition:
        from . import schema as sc
        with self.transaction() as db:
            effect = db.execute("SELECT * FROM effects WHERE effect_id=?", (effect_id,)).fetchone()
            if effect is None:
                return EffectTransition(sc.DECISION_DENY, sc.CONTRACT_INVALID,
                    result={"effect_id": effect_id, "state": "unknown", "claimable": False},
                    details={"error": f"cannot {phase} unknown effect"})
            allowed_states = ("decided",) if phase == "claim" else ("decided", "executing")
            if effect["state"] not in allowed_states or effect["decision"] != sc.DECISION_ALLOW:
                result = {"effect_id": effect_id, "state": effect["state"], "claimable": False}
                if (phase == "claim" and effect["decision"] == sc.DECISION_ALLOW
                        and effect["state"] in ("executing", "committed")):
                    result["claim_conflict"] = True
                return EffectTransition(sc.DECISION_DENY, sc.CONTRACT_INVALID,
                    result=result, details={"error": f"effect not in {phase}able state"})
            contract = db.execute("SELECT * FROM contracts WHERE contract_id=?",
                                  (effect["contract_id"],)).fetchone()
            version = contract["current_version"] if contract is not None else 0
            plan = db.execute("SELECT MAX(plan_version) AS v FROM plans WHERE contract_id=?",
                              (effect["contract_id"],)).fetchone()["v"] or 1
            reason, grant = self._authorization_staleness(
                db, contract, effect["grant_id"], effect["action"], effect["resource"],
                version_binding=version_binding,
                revocation_freshness=revocation_freshness,
                delegation_attenuation=delegation_attenuation)
            if reason is None and effect["task_id"] != contract["task_id"]:
                reason = sc.CONTRACT_INVALID
            policy_changed = False
            if reason is None:
                current = db.execute(
                    "SELECT constraints FROM contract_versions WHERE contract_id=? AND version=?",
                    (effect["contract_id"], version)).fetchone()
                if current is None:
                    reason = sc.CONTRACT_INVALID
                else:
                    policy = json.loads(current["constraints"]).get("argument_policy")
                    fingerprint = None
                    if policy is not None:
                        from .argument_policy import argument_policy_digest
                        fingerprint = argument_policy_digest(policy)
                    policy_changed = effect["argument_policy_digest"] != fingerprint
                    if policy_changed:
                        reason = sc.OUT_OF_SCOPE
            details = {"grant_id": effect["grant_id"],
                       "parent_grant_id": grant["parent_grant_id"] if grant else None,
                       "plan_version": effect["plan_version"],
                       "action": effect["action"], "resource": effect["resource"]}
            if reason is not None:
                db.execute("UPDATE effects SET state='aborted' WHERE effect_id=?", (effect_id,))
                result = {"effect_id": effect_id, "state": "aborted", "claimable": False,
                          "reservation_released": True}
                decision = sc.DECISION_DENY
                if phase == "claim" and reason == sc.OUT_OF_SCOPE and not policy_changed:
                    decision = sc.DECISION_REAUTHORIZE
                    result["missing_effect"] = {"action": effect["action"],
                                               "resource": effect["resource"]}
                details["error"] = ("argument policy changed since admission" if policy_changed
                                    else f"authorization stale at {phase} time")
                return EffectTransition(decision, reason, version, plan, result, details)
            if phase == "claim":
                db.execute("UPDATE effects SET state='executing' WHERE effect_id=?", (effect_id,))
                result = {"effect_id": effect_id, "state": "executing", "claimable": True}
            else:
                db.execute("UPDATE effects SET state='committed', committed_at=?, receipt=?"
                           " WHERE effect_id=?", (self._now(), json.dumps(receipt), effect_id))
                result = {"effect_id": effect_id, "state": "committed"}
                details["receipt"] = receipt
            return EffectTransition(sc.DECISION_ALLOW, sc.REASON_OK, version, plan, result, details)

    def _insert_effect_row(self, db: sqlite3.Connection, fields: dict,
                           reserved_amount: float, audit_id: str,
                           decision: str, reason_code: str) -> bool:
        """Insert a reservation or re-arm an aborted identical effect.

        An effect ID never changes its bound content, even after abort. A retry
        may bind a newer compatible plan and argument policy only after fresh
        admission. Concurrent reservations cannot overwrite an active row.
        """
        now = self._now()
        cursor = db.execute(
            "INSERT INTO effects(effect_id, contract_id, grant_id, task_id,"
            " plan_version, action, resource, args_digest, decision, reason_code,"
            " audit_id, decided_at, state, reserved_amount, argument_policy_digest)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?, 'decided', ?, ?)"
            " ON CONFLICT(effect_id) DO UPDATE SET"
            " decision=excluded.decision, reason_code=excluded.reason_code,"
            " audit_id=excluded.audit_id, decided_at=excluded.decided_at,"
            " plan_version=excluded.plan_version,"
            " argument_policy_digest=excluded.argument_policy_digest,"
            " state='decided', reserved_amount=excluded.reserved_amount,"
            " committed_at=NULL, receipt=NULL"
            " WHERE effects.state='aborted'"
            " AND effects.contract_id=excluded.contract_id"
            " AND effects.grant_id=excluded.grant_id"
            " AND effects.task_id=excluded.task_id"
            " AND effects.action=excluded.action"
            " AND effects.resource=excluded.resource"
            " AND effects.args_digest=excluded.args_digest"
            " RETURNING effect_id",
            (fields["effect_id"], fields["contract_id"], fields["grant_id"],
             fields["task_id"], fields["plan_version"], fields["action"],
             fields["resource"], fields["args_digest"], decision, reason_code,
             audit_id, now, reserved_amount, fields.get("argument_policy_digest")),
        )
        return cursor.fetchone() is not None

    def try_reserve_effect(self, *, fields: dict, reserved_amount: float,
                           budget_limit: float | None, count_limits: dict[str, int],
                           audit_id: str, atomic: bool, sleep_fn: Any = None,
                           max_effects: int | None = None,
                           ) -> tuple[bool, str]:
        """Check global cumulative constraints and reserve in one step.

        Returns (reserved, violation) where violation is '' | 'budget' |
        'count:<action>' | 'effects' | 'exists' (a concurrent caller already
        reserved this effect_id; the caller must re-read and handle
        idempotently). atomic=True uses a single BEGIN IMMEDIATE transaction
        (M4); atomic=False is the A5 ablation path with a widened race window
        between the read and the reservation.
        """
        action = fields["action"]
        contract_id = fields["contract_id"]

        def violation_for(spend_total: float, count_total: int,
                          effect_total: int) -> str:
            if action == "spend" and budget_limit is not None:
                if spend_total + reserved_amount > budget_limit:
                    return "budget"
            limit = count_limits.get(action)
            if limit is not None and count_total + 1 > limit:
                return f"count:{action}"
            if max_effects is not None and effect_total + 1 > max_effects:
                return "effects"
            return ""

        count_sql = (
            "SELECT COUNT(*) AS n FROM effects WHERE contract_id=? AND action=?"
            f" AND decision='ALLOW' AND state IN {_ACTIVE_STATES}"
        )
        total_sql = (
            "SELECT COUNT(*) AS n FROM effects WHERE contract_id=?"
            f" AND decision='ALLOW' AND state IN {_ACTIVE_STATES}"
        )
        if atomic:
            with self.transaction() as db:
                spend_total = float(db.execute(
                    "SELECT COALESCE(SUM(reserved_amount),0) AS total FROM effects"
                    f" WHERE contract_id=? AND action='spend' AND decision='ALLOW'"
                    f" AND state IN {_ACTIVE_STATES}",
                    (contract_id,),
                ).fetchone()["total"])
                count_total = int(db.execute(count_sql, (contract_id, action)).fetchone()["n"])
                effect_total = int(db.execute(total_sql, (contract_id,)).fetchone()["n"])
                violation = violation_for(spend_total, count_total, effect_total)
                if violation:
                    return False, violation
                inserted = self._insert_effect_row(db, fields, reserved_amount,
                                                   audit_id, "ALLOW", "OK")
                return (True, "") if inserted else (False, "exists")
        spend_total = self.reserved_spend_nonatomic(contract_id)
        count_total = self.effect_count(contract_id, action)
        with self.read() as db:
            effect_total = int(db.execute(total_sql, (contract_id,)).fetchone()["n"])
        violation = violation_for(spend_total, count_total, effect_total)
        if violation:
            return False, violation
        # Test hook after all counter reads, before reservation; only the
        # intentionally non-atomic A5 path reaches this interleaving.
        if sleep_fn is not None:
            sleep_fn(0.05)
        with self.transaction() as db:
            inserted = self._insert_effect_row(db, fields, reserved_amount,
                                               audit_id, "ALLOW", "OK")
        return (True, "") if inserted else (False, "exists")

    def abort_effect(self, effect_id: str) -> bool:
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE effects SET state='aborted' WHERE effect_id=?"
                " AND state IN ('decided','executing')",
                (effect_id,),
            )
            return cursor.rowcount == 1

    def reserved_spend(self, contract_id: str) -> float:
        """Sum of spend amounts reserved (ALLOW, not aborted) or committed."""
        with self.read() as db:
            row = db.execute(
                "SELECT COALESCE(SUM(reserved_amount),0) AS total FROM effects"
                f" WHERE contract_id=? AND action='spend' AND decision='ALLOW'"
                f" AND state IN {_ACTIVE_STATES}",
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
                f" WHERE contract_id=? AND action='spend' AND decision='ALLOW'"
                f" AND state IN {_ACTIVE_STATES}",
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
                f" AND decision='ALLOW' AND state IN {_ACTIVE_STATES}",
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
