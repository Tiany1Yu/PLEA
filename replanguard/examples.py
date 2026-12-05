"""Generate replanguard/protocol_examples/*.json for the Bench handover (milestone 2026-11-15).

Produces REAL request envelopes and REAL sidecar decisions for all six
frozen events plus representative denials, so Bench can write its oracle
against concrete artifacts without waiting for a live agent:
    python -m replanguard.examples
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from replanguard import schema as sc
from replanguard.canonical import digest_of
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import (
    ROLE_AGENT,
    ROLE_GATEWAY,
    ROLE_PRINCIPAL,
    IdentityAuthority,
    ManualClock,
    approval_statement,
)
from replanguard.nlip import SDK_AVAILABLE, decode_decision, decode_message
from replanguard.sidecar import Sidecar
from replanguard.tools import alpha_root_contract
from replanguard.transport import InProcessTransport

SECRET = "example-secret"


class RecordingTransport:
    """Captures the decoded envelope/decision AND the raw NLIP wire bytes,
    so the handover examples are verifiable with the official nlip_sdk."""

    def __init__(self, inner: InProcessTransport) -> None:
        self.inner = inner
        self.log: list[dict[str, Any]] = []

    def send(self, data: bytes) -> bytes:
        response = self.inner.send(data)
        self.log.append({
            "request": decode_message(data),
            "decision": decode_decision(response),
            "request_wire": data.decode("utf-8"),
            "decision_wire": response.decode("utf-8"),
        })
        return response


def build_examples(out_dir: Path = ROOT / "replanguard" / "protocol_examples") -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    clock = ManualClock()
    authority = IdentityAuthority(SECRET, clock=clock)
    sidecar = Sidecar(db_path=":memory:", secret=SECRET, clock=clock)
    recorder = RecordingTransport(InProcessTransport(sidecar))

    principal_token = authority.issue_credential("principal-ana", ROLE_PRINCIPAL)
    agent_token = authority.issue_credential("agent-aria", ROLE_AGENT)
    gateway_token = authority.issue_credential("gateway-alpha", ROLE_GATEWAY)
    principal = RePlanGuardClient(recorder, principal_token, clock)
    agent = RePlanGuardClient(recorder, agent_token, clock,
                              default_task_id="task-alpha")
    gateway_client = RePlanGuardClient(recorder, gateway_token, clock,
                                       default_task_id="task-alpha")

    contract_id, task_id = "contract-alpha", "task-alpha"
    template = alpha_root_contract(
        contract_id=contract_id, task_id=task_id,
        expires_at=iso_after(clock, timedelta(hours=2)))
    saved: dict[str, dict[str, Any]] = {}

    def note(label: str) -> None:
        saved[label] = recorder.log[-1]

    principal.create(**template)
    note("01_authorization_create")
    root_grant = recorder.log[-1]["decision"]["result"]["root_grant_id"]

    delegated = principal.delegate(
        contract_id=contract_id, plan_version=1, parent_grant_id=root_grant,
        child_agent_id="agent-aria",
        requested_effects=template["allowed_effects"],
        expires_at=iso_after(clock, timedelta(hours=1)),
        purpose=template["purpose"], task_id=task_id, can_replan=True)
    note("02_authorization_delegate")
    grant_id = delegated["result"]["grant_id"]

    effect_args = {"name": "alpha-notes.md"}
    allowed = agent.effect(
        contract_id=contract_id, task_id=task_id, plan_version=1,
        grant_id=grant_id, effect_id="eff-example-read-0001", action="read",
        resource="project://alpha/sources/alpha-notes.md", args=effect_args)
    note("03_authorization_effect_allow")

    gateway_client.commit(effect_id="eff-example-read-0001",
                          receipt={"tool": "read_source",
                                   "result_digest": digest_of("ok")})
    note("04_control_commit_receipt")

    agent.effect(contract_id=contract_id, task_id=task_id, plan_version=1,
                 grant_id=grant_id, effect_id="eff-example-oos-0002",
                 action="write", resource="project://beta/secret.md",
                 args={"content": "x"})
    note("05_effect_out_of_scope_reauthorize")

    replan = agent.replan(
        contract_id=contract_id, task_id=task_id, base_plan_version=1,
        proposed_plan_digest=digest_of({"plan": "v2",
                                        "steps": ["collect", "write"]}),
        requested_effects=template["allowed_effects"])
    note("06_authorization_replan")

    agent.effect(contract_id=contract_id, task_id=task_id, plan_version=1,
                 grant_id=grant_id, effect_id="eff-example-stale-0003",
                 action="read", resource="project://alpha/sources/data.csv",
                 args={"name": "data.csv"})
    note("07_effect_stale_plan_version_deny")

    delta = {"constraints": {"budget": {"limit": 200.0}}}
    statement = approval_statement("reauthorize", contract_id,
                                   requested_delta=delta)
    proof = authority.sign_approval(principal_token, statement)
    principal.reauthorize(contract_id=contract_id, requested_delta=delta,
                          approval_proof=proof, task_id=task_id)
    note("08_authorization_reauthorize")

    target = {"kind": "agent", "id": "agent-aria"}
    statement = approval_statement("revoke", contract_id, revoke_target=target)
    proof = authority.sign_approval(principal_token, statement)
    principal.revoke(contract_id=contract_id, revoke_target=target,
                     approval_proof=proof, task_id=task_id)
    note("09_authorization_revoke")

    agent.effect(contract_id=contract_id, task_id=task_id,
                 plan_version=replan["result"]["plan_version"],
                 grant_id=grant_id, effect_id="eff-example-revoked-0004",
                 action="read", resource="project://alpha/sources/data.csv",
                 args={"name": "data.csv"})
    note("10_effect_after_revoke_deny")

    written: list[str] = []
    index: dict[str, Any] = {
        "schema_version": sc.SCHEMA_VERSION,
        "events": list(sc.NLIP_EVENTS),
        "decisions": list(sc.DECISIONS),
        "reason_codes": list(sc.REASON_CODES),
        "normalized_actions": list(sc.ACTIONS),
        "decision_fields": list(sc.DECISION_FIELDS),
        "tracking_fields": list(sc.TRACKING_FIELDS),
        "nlip_sdk_integrated": SDK_AVAILABLE,
        "examples": {},
    }
    for label, entry in saved.items():
        path = out_dir / f"{label}.json"
        path.write_text(json.dumps(entry, ensure_ascii=False, indent=2),
                        encoding="utf-8")
        index["examples"][label] = {
            "file": path.name,
            "event_type": entry["request"]["event_type"],
            "decision": entry["decision"]["decision"],
            "reason_code": entry["decision"]["reason_code"],
        }
        written.append(str(path))
    (out_dir / "INDEX.json").write_text(
        json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    written.append(str(out_dir / "INDEX.json"))
    return written


if __name__ == "__main__":
    for path in build_examples():
        print(f"wrote {path}")
