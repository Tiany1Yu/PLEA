"""Server-verifiable identity credentials and Principal approval proofs.

Trust boundary (docs/01 section 2/3): every request carries a credential the
sidecar can verify itself. Self-reported principal/agent identity inside the
message body is NEVER trusted: the sidecar uses the verified subject only,
and rejects body claims that contradict it.

Token format: base64url(claims JSON) + "." + base64url(HMAC-SHA256(claims)).
Claims: sub (subject id), role (principal|agent|gateway), iat, exp, jti.
Tokens are issued by the trusted IdentityAuthority (Principal signing /
approval channel side); the sidecar only verifies.

Approval proofs bind a Principal to an exact statement (contract_id +
requested delta or revoke target + nonce), so a proof captured from one
request cannot authorize a different one.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from uuid import uuid4

from .canonical import canonical_json, digest_of

ROLE_PRINCIPAL = "principal"
ROLE_AGENT = "agent"
ROLE_GATEWAY = "gateway"
ROLES = (ROLE_PRINCIPAL, ROLE_AGENT, ROLE_GATEWAY)


class IdentityError(ValueError):
    """A credential or approval proof failed server-side verification."""


@dataclass(frozen=True)
class Identity:
    subject: str
    role: str
    token_id: str
    issued_at: datetime
    expires_at: datetime


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


class Clock:
    """Real wall clock. Tests substitute ManualClock."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class ManualClock(Clock):
    """Deterministic clock for tests and reproducible demos."""

    def __init__(self, start: datetime | None = None) -> None:
        self._now = start or datetime(2026, 11, 14, 12, 0, 0, tzinfo=timezone.utc)

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now += delta

    def set(self, when: datetime) -> None:
        self._now = when


class IdentityAuthority:
    """Trusted issuer. Lives on the Principal/setup side, never model-facing."""

    def __init__(self, server_secret: str | bytes, clock: Clock | None = None) -> None:
        if isinstance(server_secret, str):
            server_secret = server_secret.encode("utf-8")
        self._secret = server_secret
        self.clock = clock or Clock()

    def _sign(self, message: bytes) -> bytes:
        return hmac.new(self._secret, message, hashlib.sha256).digest()

    def issue_credential(
        self, subject: str, role: str, ttl: timedelta = timedelta(hours=2)
    ) -> str:
        if role not in ROLES:
            raise IdentityError(f"unknown role {role!r}")
        if not subject:
            raise IdentityError("subject required")
        now = self.clock.now()
        claims = {
            "sub": subject,
            "role": role,
            "iat": now.isoformat(),
            "exp": (now + ttl).isoformat(),
            "jti": f"tok-{uuid4().hex}",
        }
        body = canonical_json(claims).encode("utf-8")
        return f"{_b64e(body)}.{_b64e(self._sign(body))}"

    def verify_credential(self, token: Any) -> Identity:
        if not isinstance(token, str) or token.count(".") != 1:
            raise IdentityError("malformed credential")
        body_b64, sig_b64 = token.split(".")
        try:
            body = _b64d(body_b64)
            signature = _b64d(sig_b64)
        except (ValueError, TypeError) as exc:
            raise IdentityError("malformed credential encoding") from exc
        if not hmac.compare_digest(signature, self._sign(body)):
            raise IdentityError("credential signature mismatch")
        try:
            claims = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IdentityError("credential claims not JSON") from exc
        for key in ("sub", "role", "iat", "exp", "jti"):
            if key not in claims:
                raise IdentityError(f"credential missing claim {key}")
        expires = datetime.fromisoformat(claims["exp"])
        if self.clock.now() >= expires:
            raise IdentityError("credential expired")
        return Identity(
            subject=claims["sub"],
            role=claims["role"],
            token_id=claims["jti"],
            issued_at=datetime.fromisoformat(claims["iat"]),
            expires_at=expires,
        )

    def sign_approval(
        self,
        principal_token: str,
        statement: dict[str, Any],
        ttl: timedelta = timedelta(minutes=10),
    ) -> dict[str, Any]:
        """Principal channel signs an exact approval statement."""
        identity = self.verify_credential(principal_token)
        if identity.role != ROLE_PRINCIPAL:
            raise IdentityError("only a Principal credential can sign approvals")
        now = self.clock.now()
        proof = {
            "proof_id": f"prf-{uuid4().hex}",
            "principal_id": identity.subject,
            "statement_digest": digest_of(statement),
            "issued_at": now.isoformat(),
            "expires_at": (now + ttl).isoformat(),
        }
        payload = canonical_json(proof).encode("utf-8")
        proof["signature"] = _b64e(self._sign(payload))
        return proof

    def verify_approval(self, proof: dict[str, Any], statement: dict[str, Any]) -> str:
        """Verify an approval proof against the exact statement; return principal_id."""
        if not isinstance(proof, dict):
            raise IdentityError("approval_proof must be an object")
        signature = proof.get("signature")
        if not isinstance(signature, str):
            raise IdentityError("approval_proof missing signature")
        core = {k: v for k, v in proof.items() if k != "signature"}
        for key in ("proof_id", "principal_id", "statement_digest", "issued_at", "expires_at"):
            if key not in core:
                raise IdentityError(f"approval_proof missing {key}")
        expected = self._sign(canonical_json(core).encode("utf-8"))
        try:
            provided = _b64d(signature)
        except (ValueError, TypeError) as exc:
            raise IdentityError("malformed approval signature") from exc
        if not hmac.compare_digest(provided, expected):
            raise IdentityError("approval signature mismatch")
        if core["statement_digest"] != digest_of(statement):
            raise IdentityError("approval statement digest mismatch")
        if self.clock.now() >= datetime.fromisoformat(core["expires_at"]):
            raise IdentityError("approval proof expired")
        return core["principal_id"]


def approval_statement(kind: str, contract_id: str, **fields: Any) -> dict:
    """Canonical statement bound by an approval proof.

    Both signer (Principal channel) and verifier (sidecar) build this from
    the same request fields, so a proof only ever authorizes one exact
    reauthorize delta or revoke target. Single-use is enforced via proof_id.
    """
    return {"kind": kind, "contract_id": contract_id, **fields}
