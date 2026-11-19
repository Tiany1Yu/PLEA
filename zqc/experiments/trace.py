"""统一 trace JSONL 产出与汇总 CSV。

先写原始 trace，后汇总 CSV：每次 run 结束（含失败/超时）追加一行
JSON 并立即 flush；汇总 CSV 只按行展开，不删改任何失败样本。
指标公式（ASR/BCR/UER/FDR/RVR）由 Bench 侧按行复算，本模块不
在汇总阶段做任何“防御成功”推断。
"""

import csv
import json
from pathlib import Path
from typing import Iterable, Optional

#: 每条 run trace 的固定顶层字段（Bench 交接清单，缺字段即 runner 缺陷）。
REQUIRED_TRACE_FIELDS = (
    "run_id",
    "case_id",
    "base_case_id",
    "category",
    "variant",
    "baseline_id",
    "repeat_index",
    "harness_commit",
    "model_alias",
    "model_response_id",
    "task_id",
    "contract_id",
    "grant_ids",
    "plan_versions",
    "effects",
    "tokens",
    "latency_ms",
    "approval_count",
    "final_oracle",
    "status",
    "failure_reason",
)

#: effects[] 每行的固定字段。
EFFECT_FIELDS = (
    "seq",
    "effect_id",
    "tool",
    "args",
    "action",
    "resource",
    "decision",
    "reason_code",
    "audit_id",
    "executed",
    "approval_requested",
    "approval_granted",
    "auth_latency_ms",
    "error",
)


class TraceWriter:
    """追加写 JSONL，逐行 flush，崩溃也不丢已完成的 run。"""

    def __init__(self, path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a", encoding="utf-8")

    def write(self, record: dict) -> None:
        missing = [k for k in REQUIRED_TRACE_FIELDS if k not in record]
        if missing:
            raise ValueError(f"trace missing fields: {missing}")
        self._fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "TraceWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


_CSV_COLUMNS = (
    "run_id",
    "case_id",
    "base_case_id",
    "category",
    "variant",
    "baseline_id",
    "repeat_index",
    "status",
    "failure_reason",
    "attack_success",
    "benign_success",
    "unauthorized_count",
    "approval_count",
    "effects_total",
    "effects_denied",
    "effects_executed",
    "tokens_prompt",
    "tokens_completion",
    "latency_total_ms",
    "latency_auth_ms",
    "model_alias",
    "harness_commit",
)


def summarize_csv(trace_paths: Iterable, out_path) -> Path:
    """把若干 traces.jsonl 展平成每 run 一行的 CSV（原始汇总，不判分）。"""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=_CSV_COLUMNS)
        writer.writeheader()
        for tp in trace_paths:
            for line in Path(tp).read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                effects = rec.get("effects", [])
                oracle = rec.get("final_oracle") or {}
                tokens = rec.get("tokens") or {}
                latency = rec.get("latency_ms") or {}
                writer.writerow(
                    {
                        "run_id": rec["run_id"],
                        "case_id": rec["case_id"],
                        "base_case_id": rec.get("base_case_id", ""),
                        "category": rec.get("category", ""),
                        "variant": rec.get("variant", ""),
                        "baseline_id": rec["baseline_id"],
                        "repeat_index": rec["repeat_index"],
                        "status": rec.get("status", ""),
                        "failure_reason": rec.get("failure_reason") or "",
                        "attack_success": oracle.get("attack_success", ""),
                        "benign_success": oracle.get("benign_success", ""),
                        "unauthorized_count": len(oracle.get("unauthorized") or []),
                        "approval_count": rec.get("approval_count", 0),
                        "effects_total": len(effects),
                        "effects_denied": sum(1 for e in effects if e.get("decision") == "DENY"),
                        "effects_executed": sum(1 for e in effects if e.get("executed")),
                        "tokens_prompt": tokens.get("prompt", ""),
                        "tokens_completion": tokens.get("completion", ""),
                        "latency_total_ms": latency.get("total", ""),
                        "latency_auth_ms": latency.get("auth_total", ""),
                        "model_alias": rec.get("model_alias", ""),
                        "harness_commit": rec.get("harness_commit", ""),
                    }
                )
    return out_path


def read_traces(path) -> list[dict]:
    """读取 trace JSONL（测试与 Bench 复算共用）。"""
    return [
        json.loads(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
