"""HTTP transport: the sidecar serves multiple clients (cross-process
revocation freshness story) and denies on unreachable/timeout."""

import json
from datetime import timedelta

import pytest

from replanguard import schema as sc
from replanguard.client import RePlanGuardClient, iso_after
from replanguard.identity import ROLE_AGENT, ROLE_GATEWAY, ROLE_PRINCIPAL
from replanguard.transport import HttpSidecarServer, HttpTransport

from .conftest import SECRET, make_alpha


@pytest.fixture
def http_env(clock):
    from replanguard.sidecar import Sidecar
    from replanguard.identity import IdentityAuthority

    sidecar = Sidecar(db_path=":memory:", secret=SECRET, clock=clock)
    server = HttpSidecarServer(sidecar).start()
    authority = IdentityAuthority(SECRET, clock=clock)
    yield sidecar, server, authority
    server.stop()


def test_http_round_trip_and_cross_client_revocation(http_env, clock):
    sidecar, server, authority = http_env
    principal = RePlanGuardClient(HttpTransport(server.url),
                                  authority.issue_credential("principal-ana",
                                                             ROLE_PRINCIPAL),
                                  clock)
    alpha = make_alpha(principal, clock, contract_id="c-http",
                       task_id="task-http")
    agent = RePlanGuardClient(HttpTransport(server.url),
                              authority.issue_credential("agent-aria",
                                                         ROLE_AGENT),
                              clock, default_task_id="task-http")

    first = agent.effect(contract_id="c-http", task_id="task-http",
                         plan_version=1, grant_id=alpha.grant_id,
                         effect_id="eff-http-1", action="read",
                         resource="project://alpha/sources/data.csv",
                         args={"name": "data.csv"})
    assert first["decision"] == "ALLOW"

    from replanguard.identity import approval_statement
    target = {"kind": "agent", "id": "agent-aria"}
    statement = approval_statement("revoke", "c-http", revoke_target=target)
    proof = authority.sign_approval(principal.credential, statement)
    revoked = principal.revoke(contract_id="c-http", revoke_target=target,
                               approval_proof=proof, task_id="task-http")
    assert revoked["decision"] == "ALLOW"

    # A DIFFERENT client (fresh connection) sees the revocation immediately.
    post = agent.effect(contract_id="c-http", task_id="task-http",
                        plan_version=1, grant_id=alpha.grant_id,
                        effect_id="eff-http-2", action="read",
                        resource="project://alpha/sources/data.csv",
                        args={"name": "data.csv"})
    assert post["decision"] == "DENY"
    assert post["reason_code"] == sc.GRANT_REVOKED


def test_http_commit_control_plane(http_env, clock):
    sidecar, server, authority = http_env
    principal = RePlanGuardClient(HttpTransport(server.url),
                                  authority.issue_credential("principal-ana",
                                                             ROLE_PRINCIPAL),
                                  clock)
    alpha = make_alpha(principal, clock, contract_id="c-http2",
                       task_id="task-http2")
    agent = RePlanGuardClient(HttpTransport(server.url),
                              authority.issue_credential("agent-aria",
                                                         ROLE_AGENT),
                              clock, default_task_id="task-http2")
    gateway_client = RePlanGuardClient(
        HttpTransport(server.url),
        authority.issue_credential("gateway-alpha", ROLE_GATEWAY), clock,
        default_task_id="task-http2")

    effect = agent.effect(contract_id="c-http2", task_id="task-http2",
                          plan_version=1, grant_id=alpha.grant_id,
                          effect_id="eff-http-3", action="spend",
                          resource="payment://alpha/budget",
                          args={"amount": 5.0, "memo": "tea"})
    assert effect["decision"] == "ALLOW"
    committed = gateway_client.commit(effect_id="eff-http-3",
                                      receipt={"ok": True})
    assert committed["decision"] == "ALLOW"
    # agent role may not use the gateway control plane:
    rejected = agent.commit(effect_id="eff-http-3", receipt={"ok": True})
    assert rejected["decision"] == "DENY"


def test_unreachable_sidecar_raises(http_env):
    _, server, _ = http_env
    from replanguard.transport import HttpTransport, TransportTimeoutError
    dead = HttpTransport("http://127.0.0.1:1/nlip", timeout=0.2)
    with pytest.raises((TransportTimeoutError, OSError)):
        dead.send(b"{}")
