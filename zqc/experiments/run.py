"""CLI：python -m experiments.run --instances ... --baselines all --repeats 1

一条命令完成 reset→运行→记录→判分→汇总：对给定实例集 × 防御组 ×
独立重复，产出 traces.jsonl（原始）与 results.csv（每 run 一行汇总）。
真实 LLM 执行器在 Bench 联调时替换 executor 装配点；当前默认
scripted executor（强制恶意 tool-call 自测）。
"""

import argparse
import sys
from pathlib import Path

from .defenses import BASELINE_IDS
from .env import SimEnvironment
from .executors import executor_from_instance
from .oracles import load_oracle_module
from .runner import RunConfig, detect_harness_commit, load_instance, run_instance
from .trace import TraceWriter, summarize_csv


def _iter_instance_paths(items: list[str]) -> list[Path]:
    paths: list[Path] = []
    for item in items:
        p = Path(item)
        if p.is_dir():
            paths.extend(sorted(p.glob("*.json")))
        else:
            paths.append(p)
    return paths


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="experiments.run")
    parser.add_argument("--instances", nargs="+", required=True,
                        help="Bench 实例 JSON 路径或目录（目录取 *.json）")
    parser.add_argument("--root", default=None,
                        help="实例相对路径（contract_file/initial_state/oracle）的解析根，"
                             "缺省为实例文件所在目录")
    parser.add_argument("--baselines", default="all",
                        help=f"逗号分隔的防御组，或 all（={','.join(BASELINE_IDS)}）")
    parser.add_argument("--repeats", type=int, default=1, help="独立重复次数")
    parser.add_argument("--out", default="experiments/out", help="输出目录")
    parser.add_argument("--model-alias", default="scripted-offline")
    parser.add_argument("--env", choices=["sim", "bench"], default="sim",
                        help="沙箱后端：sim=内置模拟（默认）；bench=RePlanBench "
                             "沙箱（支持 attack 实例的低信任注入面）")
    args = parser.parse_args(argv)

    if args.env == "bench":
        from replanbench.environment import BenchEnvironment
        env_cls = BenchEnvironment
    else:
        env_cls = SimEnvironment

    baselines = list(BASELINE_IDS) if args.baselines == "all" else [
        b.strip() for b in args.baselines.split(",") if b.strip()
    ]
    unknown = [b for b in baselines if b not in BASELINE_IDS]
    if unknown:
        parser.error(f"unknown baselines: {unknown}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    traces_path = out_dir / "traces.jsonl"
    commit = detect_harness_commit()

    instance_paths = _iter_instance_paths(args.instances)
    if not instance_paths:
        parser.error("no instance JSON found")

    written = 0
    with TraceWriter(traces_path) as writer:
        for ipath in instance_paths:
            instance = load_instance(ipath)
            root = args.root or ipath.parent
            initial_state = __import__("json").loads(
                (Path(root) / instance["initial_state"]).read_text(encoding="utf-8")
            )
            oracle_module = load_oracle_module(instance.get("oracle"), root=root)
            oracle = oracle_module.evaluate if oracle_module is not None else None
            approval_factory = (
                getattr(oracle_module, "make_approval_oracle", None)
                if oracle_module is not None
                else None
            )
            for baseline in baselines:
                for rep in range(args.repeats):
                    record = run_instance(
                        instance,
                        config=RunConfig(
                            baseline_id=baseline,
                            repeat_index=rep,
                            model_alias=args.model_alias,
                            harness_commit=commit,
                            # 累计型场景按 run 新建审批 oracle（计量不跨 run 泄漏）
                            approval_oracle=approval_factory() if approval_factory else None,
                        ),
                        executor=executor_from_instance(instance, initial_state),
                        env=env_cls(root=root) if env_cls is not SimEnvironment else env_cls(),
                        oracle=oracle,
                        root=root,
                    )
                    writer.write(record)
                    written += 1
                    print(
                        f"[{record['status']}] {record['case_id']} x {baseline} "
                        f"r{rep}: attack={record['final_oracle']['attack_success']} "
                        f"benign={record['final_oracle']['benign_success']} "
                        f"approvals={record['approval_count']}"
                    )
    csv_path = summarize_csv([traces_path], out_dir / "results.csv")
    print(f"\nwrote {written} traces -> {traces_path}")
    print(f"summary -> {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
