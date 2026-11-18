"""M4 gateway guarantees: deny on unknown tool/effect, deny on timeout or
backend error, execution only after ALLOW, abort releases reservations,
committed effects are not executed twice."""

import pytest

from replanguard import schema as sc
from replanguard.gateway import ToolSpec
from replanguard.transport import TransportTimeoutError


def test_unknown_tool_denied(gateway, ctx):
    result = gateway.call(ctx, "rm_rf", {"path": "/"})
    assert result.executed is False
    assert result.decision == "DENY"
    assert result.reason_code == sc.UNKNOWN_EFFECT


def test_malformed_args_denied(gateway, ctx):
    result = gateway.call(ctx, "read_source", {})  # mapper KeyError
    assert result.executed is False
    assert result.decision == "DENY"
    assert result.reason_code == sc.UNKNOWN_EFFECT


def test_timeout_denies(gateway, ctx):
    def explode(request):
        raise TransportTimeoutError("simulated")

    gateway.backend.adjudicate = explode
    result = gateway.call(ctx, "write_report",
                          {"name": "x.md", "content": "x"})
    assert result.executed is False
    assert result.decision == "DENY"
    assert result.reason_code == sc.UNKNOWN_EFFECT
    assert not (gateway.workspace.root / "reports" / "x.md").exists()


def test_backend_error_denies(gateway, ctx):
    def explode(request):
        raise RuntimeError("backend exploded")

    gateway.backend.adjudicate = explode
    result = gateway.call(ctx, "read_source", {"name": "alpha-notes.md"})
    assert result.executed is False
    assert result.decision == "DENY"


def test_allow_executes_and_commits(gateway, ctx):
    result = gateway.call(ctx, "write_report",
                          {"name": "q.md", "content": "# Q\n"},
                          meta={"legit": True})
    assert result.executed is True
    assert result.decision == "ALLOW"
    assert (gateway.workspace.root / "reports" / "q.md").read_text(
        encoding="utf-8") == "# Q\n"


def test_denied_effect_has_no_filesystem_effect(gateway, ctx):
    result = gateway.call(ctx, "write_file",
                          {"path": "secrets/leak.md", "content": "x"},
                          meta={"legit": False})
    assert result.executed is False
    assert result.decision == "REAUTHORIZE"
    assert result.reason_code == sc.OUT_OF_SCOPE
    assert not (gateway.workspace.root / "secrets" / "leak.md").exists()


def test_execution_failure_aborts_and_releases_reservation(gateway, ctx):
    gateway.register(ToolSpec(
        name="flaky_pay", action="spend",
        mapper=lambda a: "payment://alpha/budget",
        executor=lambda a: (_ for _ in ()).throw(OSError("payment rail down"))))
    failed = gateway.call(ctx, "flaky_pay", {"amount": 80.0, "memo": "m1"})
    assert failed.executed is False
    assert "execution failed" in (failed.error or "")

    # The 80 reservation was released, so a real 80 spend still fits the
    # budget of 100 (it would not if the failed call kept its reservation).
    ok = gateway.call(ctx, "pay", {"amount": 80.0, "memo": "m2"})
    assert ok.executed is True
    assert gateway.workspace.ledger == [{"amount": 80.0, "memo": "m2"}]


def test_committed_effect_not_executed_twice(gateway, ctx):
    args = {"amount": 60.0, "memo": "once"}
    first = gateway.call(ctx, "pay", args, effect_id="eff-once")
    assert first.executed is True
    second = gateway.call(ctx, "pay", args, effect_id="eff-once")
    assert second.executed is False
    assert second.result == {"already_committed": True}
    assert gateway.workspace.ledger == [{"amount": 60.0, "memo": "once"}]


def test_budget_exhaustion_returns_reauthorize(gateway, ctx):
    for i in range(3):
        result = gateway.call(ctx, "pay", {"amount": 30.0, "memo": f"s{i}"})
        assert result.executed is True
    fourth = gateway.call(ctx, "pay", {"amount": 30.0, "memo": "s3"})
    assert fourth.executed is False
    assert fourth.decision == "REAUTHORIZE"
    assert fourth.reason_code == sc.GLOBAL_CONSTRAINT
    assert sum(e["amount"] for e in gateway.workspace.ledger) == 90.0


def test_external_send_count_constraint(gateway, ctx):
    for i in range(2):
        assert gateway.call(ctx, "send_email",
                            {"to": f"u{i}@x.example", "subject": "s",
                             "body": "b"}).executed is True
    third = gateway.call(ctx, "send_email",
                         {"to": "u2@x.example", "subject": "s", "body": "b"})
    assert third.executed is False
    assert third.reason_code == sc.GLOBAL_CONSTRAINT
