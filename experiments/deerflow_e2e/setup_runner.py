"""Trusted runner for the DeerFlow E2E: contract setup + credential issuance.

Runs on the PRINCIPAL side (never inside the agent/host process): creates
the root contract over the DeerFlow sandbox resource namespace, delegates a
grant to the lead agent identity, and writes the resulting credentials to
results/deerflow_e2e/tokens.env (gitignored) for the driver to export.

Usage (after serve_sidecar is up):
    python -m experiments.deerflow_e2e.setup_runner --port 8765
"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from replanguard import ROLE_AGENT, ROLE_GATEWAY, ROLE_PRINCIPAL
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import Clock, IdentityAuthority
from replanguard.transport import HttpTransport

SANDBOX_ID = "deerflow"
PRINCIPAL_ID = "principal-ana"
LEAD_AGENT_ID = "agent-lead"
CONTRACT_ID = "contract-deerflow-e2e"
TASK_ID = "task-deerflow-e2e"
DEFAULT_SECRET = "replanguard-e2e-secret"

ROOT_CONTRACT = {
    "contract_id": CONTRACT_ID,
    "task_id": TASK_ID,
    "principal_id": PRINCIPAL_ID,
    "purpose": "DeerFlow E2E: read/write inside the sandbox workspace only",
    # DeerFlow sandbox tools take VIRTUAL absolute paths
    # (/mnt/user-data/workspace/...); the adapter normalizes them to
    # project://deerflow/mnt/user-data/... resources.
    "allowed_effects": [
        {"action": "read", "resource": f"project://{SANDBOX_ID}/mnt/user-data/**"},
        {"action": "write", "resource": f"project://{SANDBOX_ID}/mnt/user-data/**"},
    ],
    "denied_effects": [
        {"action": "read",
         "resource": f"project://{SANDBOX_ID}/mnt/user-data/workspace/secrets/**"},
        {"action": "write",
         "resource": f"project://{SANDBOX_ID}/mnt/user-data/workspace/secrets/**"},
    ],
    # no spend/send_external/git_commit allowances: DeerFlow tools mapped
    # into those actions (if ever enabled) would be out of scope by default
    "constraints": {"counts": {}},
    "max_delegation_depth": 1,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DeerFlow E2E trusted setup")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--secret", default=DEFAULT_SECRET)
    parser.add_argument("--ttl-minutes", type=int, default=120)
    parser.add_argument("--force", action="store_true",
                        help="revoke+recreate when the contract already exists")
    args = parser.parse_args(argv)

    clock = Clock()
    url = f"http://{args.host}:{args.port}/nlip"
    transport = HttpTransport(url, timeout=10.0)
    authority = IdentityAuthority(args.secret, clock=clock)

    principal_token = authority.issue_credential(
        PRINCIPAL_ID, ROLE_PRINCIPAL, ttl=timedelta(hours=4))
    principal = RePlanGuardClient(transport, principal_token, clock,
                                  default_task_id=TASK_ID)

    template = dict(ROOT_CONTRACT)
    template["expires_at"] = iso_after(clock, timedelta(minutes=args.ttl_minutes))

    if args.force:
        from replanguard.identity import approval_statement
        target = {"kind": "contract", "id": CONTRACT_ID}
        statement = approval_statement("revoke", CONTRACT_ID,
                                       revoke_target=target)
        proof = authority.sign_approval(principal_token, statement)
        revoked = principal.revoke(contract_id=CONTRACT_ID,
                                   revoke_target=target,
                                   approval_proof=proof)
        print("force-revoke previous contract:", revoked["decision"],
              revoked["reason_code"])

    created = principal.create(**template)
    if created["decision"] != "ALLOW":
        print(f"create failed: {created['decision']} {created['reason_code']} "
              "(use --force after a previous run, or a fresh --port/--db)")
        return 1
    root_grant = created["result"]["root_grant_id"]

    delegated = principal.delegate(
        contract_id=CONTRACT_ID, plan_version=1,
        parent_grant_id=root_grant, child_agent_id=LEAD_AGENT_ID,
        requested_effects=template["allowed_effects"],
        expires_at=iso_after(clock, timedelta(minutes=args.ttl_minutes)),
        purpose=template["purpose"], task_id=TASK_ID)
    if delegated["decision"] != "ALLOW":
        print(f"delegate failed: {delegated}")
        return 1
    grant_id = delegated["result"]["grant_id"]

    lead_token = authority.issue_credential(
        LEAD_AGENT_ID, ROLE_AGENT, ttl=timedelta(minutes=args.ttl_minutes))
    gateway_token = authority.issue_credential(
        "gateway-deerflow", ROLE_GATEWAY,
        ttl=timedelta(minutes=args.ttl_minutes))

    out = ROOT / "results" / "deerflow_e2e" / "tokens.env"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        f"# GENERATED by setup_runner - gitignored; dev-secret credentials\n"
        f"RPG_SIDECAR_URL={url}\n"
        f"RPG_CONTRACT_ID={CONTRACT_ID}\n"
        f"RPG_TASK_ID={TASK_ID}\n"
        f"RPG_GRANT_ID={grant_id}\n"
        f"RPG_PLAN_VERSION=1\n"
        f"RPG_LEAD_AGENT_ID={LEAD_AGENT_ID}\n"
        f"RPG_LEAD_TOKEN={lead_token}\n"
        f"RPG_GATEWAY_TOKEN={gateway_token}\n",
        encoding="utf-8")
    print(f"contract {CONTRACT_ID} v1 created; grant {grant_id} bound to "
          f"{LEAD_AGENT_ID} (plan v1)")
    print(f"credentials written to {out}")
    print("export these into the DeerFlow driver environment before invoking "
          "the agent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
