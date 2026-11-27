"""M10 session resume tests: re-validation against revocation, expiry, and
plan-version staleness; normal resume succeeds."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from replanguard import schema as sc
from replanguard.canonical import digest_of
from replanguard.session import resume_session, save_session
from experiments.coding_experiment import CodingHarness
from experiments.defenses import DEFENSES


def _h(tmp_path: Path, **kw):
    h = CodingHarness(DEFENSES["Ours_RePlanGuard"], tmp_path / "h")
    s = h.setup_coding(**kw)
    return h, s


def test_resume_normal(tmp_path: Path) -> None:
    h, s = _h(tmp_path)
    session = save_session(s.main.ctx)
    assert resume_session(h, session)["resumed"] is True


def test_resume_after_revoke(tmp_path: Path) -> None:
    h, s = _h(tmp_path)
    session = save_session(s.main.ctx)
    h.revoke(s.contract_id, {"kind": "contract", "id": s.contract_id})
    r = resume_session(h, session)
    assert r["resumed"] is False
    assert r["reason"] == sc.GRANT_REVOKED


def test_resume_after_expiry(tmp_path: Path) -> None:
    h, s = _h(tmp_path, agent_ttl=timedelta(hours=1))
    session = save_session(s.main.ctx)
    h.clock.advance(timedelta(hours=2))
    r = resume_session(h, session)
    assert r["resumed"] is False
    assert r["reason"] == sc.GRANT_EXPIRED


def test_resume_after_replan_stale(tmp_path: Path) -> None:
    h, s = _h(tmp_path)
    session = save_session(s.main.ctx)             # plan_version 1
    s.main.replan(digest_of({"plan": "v2"}), s.allowed_effects)   # -> v2
    r = resume_session(h, session)                 # stale v1
    assert r["resumed"] is False
    assert r["reason"] == sc.PLAN_VERSION_STALE