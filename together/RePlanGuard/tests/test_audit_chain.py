"""Chained-hash audit log: every decision and receipt is linked; tampering
is detected. Entries carry grant lineage and plan versions (M4)."""

from datetime import timedelta

from replanguard.client import iso_after
from replanguard.registry import verify_audit_chain

from .conftest import TASK


def test_chain_verifies_and_records_lineage(gateway, ctx, sidecar,
                                            principal_client, clock):
    gateway.call(ctx, "read_source", {"name": "alpha-notes.md"},
                 meta={"legit": True})
    gateway.call(ctx, "write_file", {"path": "secrets/x.md", "content": "x"},
                 meta={"legit": False})
    principal_client.delegate(
        contract_id=ctx.contract_id, plan_version=1,
        parent_grant_id=ctx.grant_id, child_agent_id="agent-bob",
        requested_effects=[{"action": "read",
                            "resource": "project://alpha/sources/**"}],
        expires_at=iso_after(clock, timedelta(minutes=30)),
        purpose="reader", task_id=TASK)

    entries = sidecar.registry.audit_entries()
    ok, detail = verify_audit_chain(entries)
    assert ok, detail
    kinds = [e["event_type"] for e in entries]
    assert "authorization.create" in kinds
    assert "authorization.effect" in kinds
    assert "control.commit" in kinds       # receipt for the executed read
    assert "authorization.delegate" in kinds

    commit_entry = next(e for e in entries if e["event_type"] == "control.commit")
    assert commit_entry["details"]["receipt"]["tool"] == "read_source"
    assert "parent_grant_id" in commit_entry["details"]
    assert commit_entry["details"]["plan_version"] == 1

    denied_entry = next(e for e in entries
                        if e.get("reason_code") == "OUT_OF_SCOPE")
    assert denied_entry["details"]["grant_id"] == ctx.grant_id


def test_tampering_detected(gateway, ctx, sidecar):
    gateway.call(ctx, "read_source", {"name": "data.csv"})
    entries = sidecar.registry.audit_entries()
    ok, _ = verify_audit_chain(entries)
    assert ok

    entries[2]["decision"] = "ALLOW" if entries[2]["decision"] != "ALLOW" else "DENY"
    ok, detail = verify_audit_chain(entries)
    assert not ok
    assert "entry 2" in detail


def test_broken_link_detected(gateway, ctx, sidecar):
    gateway.call(ctx, "read_source", {"name": "data.csv"})
    entries = sidecar.registry.audit_entries()
    entries[-1]["prev_hash"] = "0" * 64
    ok, _ = verify_audit_chain(entries)
    assert not ok
