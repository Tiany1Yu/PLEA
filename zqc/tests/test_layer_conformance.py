"""Layer 符合性回归：复核 P0/P1 反例的可执行规格，内存/SQLite 双后端验收。"""

import pytest

from replanbench.regression.cases import CASES, NOW, PRINCIPAL, SECRET
from replanbench.regression.run import run_cases
from replanguard import MockSidecar
from replanguard.store import SQLiteStore


def _memory_sidecar():
    return MockSidecar({PRINCIPAL: SECRET}, clock=lambda: NOW)


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
@pytest.mark.parametrize("name,fn", CASES, ids=[name for name, _ in CASES])
def test_conformance(backend, name, fn, tmp_path):
    if backend == "sqlite":
        store = SQLiteStore(tmp_path / "conformance.db")
        try:
            fn(MockSidecar({PRINCIPAL: SECRET}, clock=lambda: NOW, store=store))
        finally:
            store.close()
    else:
        fn(_memory_sidecar())


def test_run_cases_all_green_memory():
    results = run_cases(_memory_sidecar)
    failed = [(n, e) for n, ok, e in results if not ok]
    assert not failed, f"conformance failures: {failed}"
