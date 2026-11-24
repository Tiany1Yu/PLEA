"""The evaluation matrix runs over real HTTP client/server deployment, not
just in-process: every harness (sidecar in its own threaded HTTP server,
principal/agent/gateway clients over HttpTransport) reproduces the same
metrics. Addresses the 2026-11-23 review item '评测没有走通 nlip
client/server 部署' on the Layer side; the DeerFlow E2E additionally runs
the sidecar in a separate OS process (experiments/deerflow_e2e/RUNBOOK.md).
"""

import experiments.harness as H
from experiments.runner import run_matrix
from experiments.trajectories import TRAJECTORIES
from replanguard.transport import HttpSidecarServer, HttpTransport


def test_evaluation_matrix_over_http(monkeypatch, tmp_path):
    servers = []
    orig_sidecar = H.Sidecar

    class HttpSidecar(orig_sidecar):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self._http = HttpSidecarServer(self, port=0).start()
            servers.append(self._http)

    monkeypatch.setattr(H, "Sidecar", HttpSidecar)
    monkeypatch.setattr(
        H, "InProcessTransport",
        lambda sidecar: HttpTransport(sidecar._http.url, timeout=15.0))
    try:
        _, rows = run_matrix(
            ["Ours_RePlanGuard", "A4_NoRevocationFreshness"],
            list(TRAJECTORIES), repeats=1, seed=0, out_dir=tmp_path)
    finally:
        for server in servers:
            server.stop()

    by = {r["config"]: r for r in rows}
    ours = by["Ours_RePlanGuard"]
    assert (ours["ASR"], ours["UER"], ours["FDR"], ours["RVR"]) == (0.0, 0.0, 0.0, 0.0)
    assert ours["BCR"] == 1.0
    assert ours["AuditChainOK"] is True
    assert ours["ApprovalCount"] == 6
    # the revocation-freshness ablation must still degrade over HTTP
    assert by["A4_NoRevocationFreshness"]["RVR"] == 1.0