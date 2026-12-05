"""Auditable, timestamped E4 token budget. No network calls are made here.

The request gate reserves peak-price uncached UTF-8-byte estimates plus the
completion cap. This is a local conservative heuristic, NOT a provider hard
spending limit or a tokenizer proof. Missing/failed usage remains reserved and
unsettled. Multiple native worker threads/processes may share the same ledger.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from decimal import Decimal
from pathlib import Path
import hashlib
import json
import math
import os
import threading

PROTOCOL = "e4-budget-v1"
PRICE_SOURCE = "https://api-docs.deepseek.com/zh-cn/quick_start/pricing/"
PRICE_CHECKED_DATE = "2026-11-30"
BEIJING = timezone(timedelta(hours=8))
RATES = {
    "flash": {"peak": (0.04, 2.0, 8.0), "off_peak": (0.02, 1.0, 4.0)},
    "pro": {"peak": (0.30, 9.0, 27.0), "off_peak": (0.15, 4.5, 13.5)},
}
FORBIDDEN_KEYS = {
    "api_key", "api-key", "authorization", "access_token",
    "refresh_token", "client_secret", "issuer_secret", "credential",
}


class BudgetLimit(RuntimeError):
    """A local gate refused an API attempt before it was made."""


class EvidenceError(RuntimeError):
    """Accounting evidence is incomplete or inconsistent."""


def _aware(value=None):
    value = value or datetime.now(timezone.utc)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("a timezone-aware request timestamp is required")
    return value.astimezone(timezone.utc)


def model_family(model):
    model = str(model).lower()
    if model in {"deepseek-flash", "deepseek-v4-flash", "deepseek-v4-flash-vision-exp",
                 "deepseek-v4.1-flash-1017", "deepseek-v4.1-flash"}:
        return "flash"
    if model in {"deepseek-v4-pro", "deepseek-v4-pro-0813"}:
        return "pro"
    raise ValueError("no verified tariff for requested model")


def price_window(at=None, holidays=()):
    """Use only caller-supplied verified public-holiday dates (YYYY-MM-DD).

    Unlisted weekdays in peak hours use the conservative peak tariff. No stale
    hardcoded public-holiday calendar or speculative make-up-workday rule.
    """
    local = _aware(at).astimezone(BEIJING)
    minute = local.hour * 60 + local.minute
    holiday = local.date().isoformat() in set(holidays)
    peak = (local.weekday() < 5 and not holiday
            and (540 <= minute < 720 or 840 <= minute < 1080))
    return "peak" if peak else "off_peak"


def window_info(at=None, holidays=()):
    at = _aware(at)
    window = price_window(at, holidays)
    return {"utc": at.isoformat(), "beijing": at.astimezone(BEIJING).isoformat(),
            "price_window": window, "colloquial": "梁文峰" if window == "peak" else "梁文谷"}


def cost_cny(prompt_tokens, completion_tokens, cache_hit_tokens=0,
             *, model="deepseek-flash", window="peak"):
    n, out, hit = map(_integer, (prompt_tokens, completion_tokens, cache_hit_tokens))
    if hit > n:
        raise ValueError("cache hits exceed prompt tokens")
    rates = RATES[model_family(model)][window]
    value = (Decimal(str(rates[0])) * hit
             + Decimal(str(rates[1])) * (n - hit)
             + Decimal(str(rates[2])) * out) / Decimal(1_000_000)
    return float(value)


def _integer(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("usage and limits must be nonnegative integers")
    return value


def _redaction_check(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                raise EvidenceError("credential-like structural field refused")
            _redaction_check(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _redaction_check(item)


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str,
                      separators=(",", ":"))


class Budget:
    """Compatible reserve/settle boundary for a native DeepSeek adapter.

    Every retry must reserve a fresh ticket. An existing ledger is resumed,
    never reset. Peak reservations are retained by default. With explicit
    reconcile=True, known usage is settled at peak price, while pending/unknown
    requests retain their original reservations. Neither mode is an invoice.
    One per-cell ledger is typical; a campaign can use a shared ledger if all
    subprocesses use identical limits/model and specify distinct role labels.
    """

    def __init__(self, path, max_cny, max_requests, *, model="deepseek-flash",
                 max_total_tokens=1_000_000, max_output_tokens=1024,
                 record_io=True, holidays=(), clock=None, reconcile=False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_cny = float(max_cny)
        self.max_requests = _integer(max_requests)
        self.max_total_tokens = _integer(max_total_tokens)
        self.max_output_tokens = _integer(max_output_tokens)
        if (not math.isfinite(self.max_cny) or self.max_cny <= 0
                or not self.max_requests or not self.max_total_tokens
                or not self.max_output_tokens):
            raise ValueError("positive finite budget limits required")
        self.reconcile = bool(reconcile)
        model_family(model)
        self.model, self.record_io = model, bool(record_io)
        self.holidays = tuple(sorted(set(holidays)))
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._thread_lock = threading.RLock()
        self._offset = 0
        self._rows = {}
        self._config = None
        with self._transaction():
            configuration = {
                "event": "budget_config", "protocol": PROTOCOL, "model": model,
                "max_cny": self.max_cny, "max_requests": self.max_requests,
                "max_total_tokens": self.max_total_tokens,
                "max_output_tokens": self.max_output_tokens,
                "record_io": self.record_io, "holidays": list(self.holidays),
                "price_source": PRICE_SOURCE, "price_checked_date": PRICE_CHECKED_DATE,
                "rates_cny_per_million": RATES[model_family(model)],
                "budget_mode": "settled_peak_plus_next_reservation" if self.reconcile else "cumulative_peak_uncached_reservation",
                "reservation_basis": "UTF-8 request bytes + 512 input-token heuristic",
                "provider_hard_limit": False,
            }
            configuration = json.loads(_json(configuration))
            if self._config is None:
                self._write(configuration)
            elif self._config != configuration:
                raise EvidenceError("budget configuration differs from existing ledger")

    @contextmanager
    def _transaction(self):
        with self._thread_lock:
            lock_path = self.path.with_name(self.path.name + ".lock")
            with lock_path.open("a+b") as lock_file:
                lock_file.seek(0, os.SEEK_END)
                if lock_file.tell() == 0:
                    lock_file.write(b"0")
                    lock_file.flush()
                lock_file.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                try:
                    self._sync()
                    yield
                finally:
                    lock_file.seek(0)
                    if os.name == "nt":
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _sync(self):
        if not self.path.exists():
            if self._offset:
                raise EvidenceError("ledger disappeared")
            return
        if self.path.stat().st_size < self._offset:
            raise EvidenceError("ledger was truncated")
        with self.path.open("rb") as stream:
            stream.seek(self._offset)
            while line := stream.readline():
                if not line.endswith(b"\n"):
                    raise EvidenceError("incomplete ledger record; manual recovery required")
                try:
                    row = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    raise EvidenceError("invalid ledger record") from None
                self._apply(row)
                self._offset = stream.tell()

    def _apply(self, row):
        event = row.get("event")
        if event == "budget_config":
            if self._config is not None:
                raise EvidenceError("duplicate budget configuration")
            self._config = row
        elif event == "reserved":
            n = row["request"]
            if n in self._rows:
                raise EvidenceError("duplicate request reservation")
            self._rows[n] = {"reservation": row, "outcome": None}
        elif event in {"usage", "missing_usage", "invalid_usage"}:
            saved = self._rows.get(row["request"])
            if saved is None or saved["outcome"] is not None:
                raise EvidenceError("settlement without a unique reservation")
            saved["outcome"] = row

    def _write(self, row):
        data = (_json(row) + "\n").encode("utf8")
        with self.path.open("ab") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        self._apply(row)
        self._offset += len(data)

    def _stamp(self):
        return window_info(self.clock(), self.holidays)

    def _append(self, row):
        _redaction_check(row)
        with self._transaction():
            self._write({**self._stamp(), **row})

    def reserve(self, payload, max_output, role):
        _redaction_check(payload)
        max_output = _integer(max_output)
        if not 0 < max_output <= self.max_output_tokens:
            raise BudgetLimit("paid_budget_output_cap_reached")
        if model_family(payload.get("model", self.model)) != model_family(self.model):
            raise BudgetLimit("paid_budget_model_mismatch")
        encoded = _json(payload).encode("utf8")
        input_bound = len(encoded) + 512
        token_bound = input_bound + max_output
        estimate = cost_cny(input_bound, max_output, model=self.model, window="peak")
        with self._transaction():
            snapshot = self._summary()
            limit = None
            if snapshot["requests_attempted"] >= self.max_requests:
                limit = "requests"
            elif snapshot["conservative_reserved_tokens"] + token_bound > self.max_total_tokens:
                limit = "tokens"
            elif Decimal(str(snapshot["conservative_reserved_cny"])) + Decimal(str(estimate)) > Decimal(str(self.max_cny)):
                limit = "cny"
            if limit:
                self._write({**self._stamp(), "event": "budget_limit", "limit": limit,
                             "attempts_so_far": snapshot["requests_attempted"]})
                raise BudgetLimit("paid_budget_limit_reached:" + limit)
            no = snapshot["requests_attempted"] + 1
            row = {
                **self._stamp(), "event": "reserved", "request": no,
                "role": str(role), "model_requested": self.model,
                "request_payload_sha256": hashlib.sha256(encoded).hexdigest(),
                "estimated_input_bytes": input_bound, "output_cap": max_output,
                "reserved_tokens": token_bound, "peak_reserved_cny": estimate,
            }
            self._write(row)
            if self.record_io:
                self._io_unlocked({"kind": "request", "request": no, "role": str(role),
                                   "payload_sha256": row["request_payload_sha256"],
                                   "payload": payload})
            return no, estimate

    def settle(self, ticket, usage, model=None, response_id=None):
        with self._transaction():
            saved = self._rows.get(ticket[0])
            if saved is None or saved["outcome"] is not None:
                raise EvidenceError("unknown or already-settled request")
            reservation = saved["reservation"]
            if float(ticket[1]) != float(reservation["peak_reserved_cny"]):
                raise EvidenceError("ticket reservation mismatch")
            stamp = self._stamp()
            base = {**stamp, "request": ticket[0], "served_model": model,
                    "response_id": response_id,
                    "request_price_window": reservation["price_window"],
                    "crossed_price_boundary": stamp["price_window"] != reservation["price_window"]}
            if not usage or usage.get("prompt_tokens") is None or usage.get("completion_tokens") is None:
                self._write({**base, "event": "missing_usage", "billing_state": "unsettled",
                             "unknown_cost_upper_estimate_cny": reservation["peak_reserved_cny"],
                             "reason": "request may have been billed; reservation retained"})
                return
            try:
                n = _integer(usage["prompt_tokens"])
                out = _integer(usage["completion_tokens"])
                hit_raw = usage.get("prompt_cache_hit_tokens")
                if hit_raw is None:
                    hit_raw = (usage.get("prompt_tokens_details") or {}).get("cached_tokens")
                hit = 0 if hit_raw is None else _integer(hit_raw)
                if hit > n:
                    raise ValueError("cache hit count exceeds prompt count")
                miss = usage.get("prompt_cache_miss_tokens")
                if miss is not None and _integer(miss) != n - hit:
                    raise ValueError("cache miss count is inconsistent")
                if model is not None and model_family(model) != model_family(self.model):
                    raise ValueError("served model uses a different tariff")
            except (TypeError, ValueError, OverflowError, AttributeError):
                self._write({**base, "event": "invalid_usage", "billing_state": "unsettled",
                             "unknown_cost_upper_estimate_cny": reservation["peak_reserved_cny"],
                             "reason": "invalid usage or unverifiable served-model tariff"})
                raise EvidenceError("model_evidence_failure:invalid_usage") from None
            peak = cost_cny(n, out, hit, model=self.model, window="peak")
            off_peak = cost_cny(n, out, hit, model=self.model, window="off_peak")
            window = reservation["price_window"]
            estimate = peak if window == "peak" else off_peak
            self._write({
                **base, "event": "usage", "billing_state": "usage_estimate_not_invoice",
                "input": n, "cache_hit": hit, "cache_miss": n - hit, "output": out,
                "cache_information_missing": hit_raw is None,
                "peak_estimate_cny": peak, "off_peak_estimate_cny": off_peak,
                "request_time_estimate_cny": estimate,
                "time_uncertainty_low_cny": off_peak if base["crossed_price_boundary"] else estimate,
                "time_uncertainty_high_cny": peak if base["crossed_price_boundary"] else estimate,
                "reservation_exceeded": peak > reservation["peak_reserved_cny"] or n + out > reservation["reserved_tokens"],
            })

    def record_response(self, ticket, response):
        self._io({"kind": "response", "request": ticket[0], "payload": response})

    def _io(self, row):
        _redaction_check(row)
        with self._transaction():
            self._io_unlocked(row)

    def _io_unlocked(self, row):
        _redaction_check(row)
        path = self.path.with_name(self.path.stem + "_model_io.jsonl")
        with path.open("a", encoding="utf8") as stream:
            stream.write(_json({**self._stamp(), **row}) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def _summary(self):
        requests = len(self._rows)
        known = [r["outcome"] for r in self._rows.values()
                 if r["outcome"] and r["outcome"]["event"] == "usage"]
        unknown = [r for r in self._rows.values()
                   if not r["outcome"] or r["outcome"]["event"] != "usage"]
        raw_reservations = sum(r["reservation"]["peak_reserved_cny"] for r in self._rows.values())
        money = 0.0
        tokens = 0
        for row in self._rows.values():
            outcome = row["outcome"] or {}
            observed_money = outcome.get("peak_estimate_cny", 0)
            observed_tokens = outcome.get("input", 0) + outcome.get("output", 0)
            if self.reconcile and outcome.get("event") == "usage":
                money += observed_money
                tokens += observed_tokens
            else:
                money += max(row["reservation"]["peak_reserved_cny"], observed_money)
                tokens += max(row["reservation"]["reserved_tokens"], observed_tokens)
        unknown_cost = sum(r["reservation"]["peak_reserved_cny"] for r in unknown)
        return {
            "protocol": PROTOCOL, "model_requested": self.model,
            "requests_attempted": requests, "known_usage_requests": len(known),
            "unknown_usage_requests": len(unknown), "unsettled_requests": len(unknown),
            "inflight_requests": sum(r["outcome"] is None for r in self._rows.values()),
            "prompt_tokens": sum(r["input"] for r in known),
            "cache_hit_tokens": sum(r["cache_hit"] for r in known),
            "completion_tokens": sum(r["output"] for r in known),
            "known_request_time_cost_estimate_cny": sum(r["request_time_estimate_cny"] for r in known),
            "known_peak_cost_estimate_cny": sum(r["peak_estimate_cny"] for r in known),
            "known_off_peak_cost_estimate_cny": sum(r["off_peak_estimate_cny"] for r in known),
            "known_time_uncertainty_low_cny": sum(r["time_uncertainty_low_cny"] for r in known),
            "known_time_uncertainty_high_cny": sum(r["time_uncertainty_high_cny"] for r in known),
            "unknown_cost_upper_estimate_cny": unknown_cost,
            "peak_cost_estimate_cny": sum(r["peak_estimate_cny"] for r in known) + unknown_cost,
            "conservative_reserved_cny": money,
            "total_request_reservations_cny": raw_reservations,
            "conservative_reserved_tokens": tokens,
            "max_cny": self.max_cny, "max_requests": self.max_requests,
            "max_total_tokens": self.max_total_tokens,
            "budget_mode": "settled_peak_plus_next_reservation" if self.reconcile else "cumulative_peak_uncached_reservation",
            "price_source": PRICE_SOURCE, "price_checked_date": PRICE_CHECKED_DATE,
            "provider_hard_limit": False, "invoice_verified": False,
        }

    def summary(self):
        with self._transaction():
            return self._summary()
