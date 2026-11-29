"""M6 demo and portability regression tests (no model API, no network)."""
from pathlib import Path

import pytest

import bench_experiments.reviewer_demo as rd
from bench_experiments.native_demo_page import render_native_page

ROOT = Path(rd.ROOT)


def test_cockpit_offers_native_card():
    assert "NATIVE-MULTIAGENT" in rd.CASES


def test_render_recorded_native_evidence():
    run = ROOT / "results" / "deerflow-native-m3-ours"
    if not (run / "traces.jsonl").exists():
        pytest.skip("recorded native evidence not present in this checkout")
    page = render_native_page(run, "recorded test", label="ours-benign-r0")
    for section in ("Authorization grant tree", "Authorization lifecycle timeline",
                    "Native subagent terminal evidence",
                    "Protected effects and commit receipts",
                    "Final deliverables", "Independent verifier checks"):
        assert section in page
    assert "df-review-a" in page and "df-review-b" in page
    assert "PASS" in page
    assert "<script" not in page  # static evidence page, no scripting


def test_langgraph_portability_workflow(tmp_path):
    """Same normal workflow on the real LangGraph host: full independent PASS."""
    pytest.importorskip("langgraph")  # host dependency (requirements-hosts.txt)
    from experiments.langgraph_portability import run
    row = run(tmp_path / "lg-port")
    assert row["verdict"] == "PASS", row["checks"]
    assert row["graph_type"].endswith("CompiledStateGraph")
    assert all(row["checks"].values())
    assert row["receipts"]["committed"] > 0
    assert 2 in row["plan_versions"]