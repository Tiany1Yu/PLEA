import pytest
from bench_experiments import runner, defenses

@pytest.fixture(autouse=True)
def _legacy_mock_only(monkeypatch):
    monkeypatch.setattr(runner, "make_defense", defenses.make_mock_defense)
