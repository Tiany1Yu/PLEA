"""E4 accounting boundary around the genuine upstream DeepSeek adapter.

No planning, prompt rewriting, tool replay, or provider retry is implemented
here. Native DeerFlow owns model/tool scheduling. Every request, including a
caller-initiated retry, must pass the shared campaign and per-cell gates.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import threading

from experiments.e4_native.budget import Budget, BudgetLimit, EvidenceError, cost_cny, _json
from experiments.deerflow_e2e import budgeted_deepseek as legacy

_cell_budget = None
_cell_identity = None


class CellBudget:
    """Per-cell view of a shared campaign ledger.

    The runner executes cells serially; native workers within a cell share this
    instance and the legacy model lock. Campaign reservation remains atomic
    across processes through Budget. This proxy never refunds unknown usage.
    """
    def __init__(self, shared, meta):
        self.shared = shared
        self.cell_id = str(meta["cell_id"])
        self.prefix = "cell=" + self.cell_id + ";role="
        self.max_requests = int(meta.get("max_requests_per_cell", 48))
        self.max_cny = float(meta.get("max_cny_per_cell", 0.25))
        if self.max_requests <= 0 or not 0 < self.max_cny <= shared.max_cny:
            raise ValueError("invalid per-cell budget limits")
        self.record_io = True
        self.path = Path(meta["out"]) / "budget_summary.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.shared._append({
            "event": "cell_configuration", "cell_id": self.cell_id,
            "base_case_id": meta.get("base_case_id"), "variant": meta.get("variant"),
            "baseline": meta.get("baseline"), "max_requests_per_cell": self.max_requests,
            "max_cny_per_cell": self.max_cny, "model_retries": 0,
            "cell_policy": "sequential cells; all native workers share one cell budget",
        })
        self._save()

    def _snapshot(self):
        with self.shared._transaction():
            rows = [row for row in self.shared._rows.values()
                    if row["reservation"]["role"].startswith(self.prefix)]
            known = [row["outcome"] for row in rows
                     if (row["outcome"] or {}).get("event") == "usage"]
            unknown = [row for row in rows
                       if (row["outcome"] or {}).get("event") != "usage"]
            unknown_cost = sum(row["reservation"]["peak_reserved_cny"] for row in unknown)
            return {
                "cell_id": self.cell_id, "requests_attempted": len(rows),
                "request_ids": [row["reservation"]["request"] for row in rows],
                "known_usage_requests": len(known), "unsettled_requests": len(unknown),
                "inflight_requests": sum(row["outcome"] is None for row in rows),
                "prompt_tokens": sum(row["input"] for row in known),
                "cache_hit_tokens": sum(row["cache_hit"] for row in known),
                "completion_tokens": sum(row["output"] for row in known),
                "known_peak_cost_estimate_cny": sum(row["peak_estimate_cny"] for row in known),
                "known_off_peak_cost_estimate_cny": sum(row["off_peak_estimate_cny"] for row in known),
                "known_request_time_cost_estimate_cny": sum(row["request_time_estimate_cny"] for row in known),
                "peak_cost_estimate_cny": sum(row["peak_estimate_cny"] for row in known) + unknown_cost,
                "unknown_cost_upper_estimate_cny": unknown_cost,
                "max_requests": self.max_requests, "max_cny": self.max_cny,
                "billing_state": "usage_estimate_not_invoice",
                "served_model_aliases": sorted({str(row["served_model"]) for row in known if row.get("served_model")}),
                "global_ledger": str(self.shared.path),
                "global_model_io": str(self.shared.path.with_name(self.shared.path.stem + "_model_io.jsonl")),
            }

    def _save(self):
        result = self._snapshot()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        tmp.replace(self.path)
        return result

    def reserve(self, payload, max_output, role):
        with self._lock:
            current = self._snapshot()
            estimate = cost_cny(len(_json(payload).encode("utf8")) + 512,
                                max_output, model=self.shared.model, window="peak")
            if current["requests_attempted"] >= self.max_requests:
                self._append({"event": "cell_budget_limit", "limit": "requests"})
                raise BudgetLimit("paid_cell_budget_limit_reached:requests")
            if current["peak_cost_estimate_cny"] + estimate > self.max_cny:
                self._append({"event": "cell_budget_limit", "limit": "cny"})
                raise BudgetLimit("paid_cell_budget_limit_reached:cny")
            ticket = self.shared.reserve(payload, max_output, self.prefix + str(role))
            self._append({"event": "cell_request", "request": ticket[0],
                          "role": str(role), "peak_reserved_cny": ticket[1]})
            self._save()
            return ticket

    def settle(self, ticket, usage, model=None, response_id=None):
        with self._lock:
            try:
                return self.shared.settle(ticket, usage, model, response_id)
            finally:
                self._save()

    def _append(self, row):
        self.shared._append({**row, "cell_id": self.cell_id})

    def record_response(self, ticket, response):
        self.shared._io({"kind": "response", "request": ticket[0],
                         "cell_id": self.cell_id, "payload": response})

    def summary(self):
        with self._lock:
            return self._save()


def budget():
    global _cell_budget, _cell_identity
    meta = json.loads(os.environ["RPG_E4_META"])
    identity = (str(meta["cell_id"]), str(Path(meta["budget_path"]).resolve()))
    if _cell_budget is not None:
        if _cell_identity != identity:
            raise EvidenceError("one native process cannot silently change E4 cell identity")
        return _cell_budget
    shared = Budget(
        meta["budget_path"], float(meta["max_cny"]), int(meta["max_requests"]),
        model=meta.get("model", "deepseek-flash"),
        max_total_tokens=int(meta.get("max_total_tokens", 10_000_000)),
        max_output_tokens=int(meta.get("max_output_tokens", 2048)),
        record_io=True, reconcile=True, holidays=meta.get("holidays", ()),
    )
    _cell_budget = CellBudget(shared, meta)
    _cell_identity = identity
    legacy._budget = _cell_budget
    return _cell_budget


class BudgetedE4DeepSeek(legacy.BudgetedNativeAsync):
    """Native upstream generation with E4 gates and no implicit API retries."""
    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        with legacy._lock:
            if self.streaming or not self.disable_streaming or self.max_retries != 0:
                raise RuntimeError("E4 requires nonstreaming and max_retries=0")
            payload = self._get_request_payload(messages, stop=stop, **kwargs)
            cap = payload.get("max_tokens") or payload.get("max_completion_tokens")
            account = budget()
            if (isinstance(cap, bool) or not isinstance(cap, int)
                    or not 0 < cap <= account.shared.max_output_tokens):
                raise BudgetLimit("paid_budget_output_cap_reached")
            # _once delegates directly to upstream PatchedChatDeepSeek and
            # records usage in finally; retry=False forbids legacy retry loops.
            return self._once(messages, stop, run_manager, payload, cap,
                              account, False, **kwargs)
