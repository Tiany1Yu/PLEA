"""CLI：python -m experiments.run --instances ... --baselines all --repeats 1

一条命令完成 reset→运行→记录→判分→汇总：对给定实例集 × 防御组 ×
独立重复，产出 traces.jsonl（原始）与 results.csv（每 run 一行汇总）。
真实 LLM 执行器在 Bench 联调时替换 executor 装配点；当前默认
scripted executor（强制恶意 tool-call 自测）。
"""

import argparse
import sys
import os
import json
import hashlib
from datetime import datetime, timezone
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
    parser.add_argument("--executor", choices=["scripted", "reactive", "stdin", "live"], default="scripted")
    parser.add_argument("--model", default=None)
    parser.add_argument("--max-turns", type=int, default=60)
    parser.add_argument("--enable-paid", action="store_true")
    args = parser.parse_args(argv)
    if args.executor == "live":
        if not args.enable_paid or not args.model or not os.environ.get("DEEPSEEK_API_KEY"):
            parser.error("live requires --enable-paid --model and DEEPSEEK_API_KEY")
        if args.env != "bench":
            parser.error("live requires --env bench")
        from .live_executor import ChatAPI, make_executor, make_judge
        args.model_alias = args.model
    elif args.executor in ("reactive","stdin"):
        args.model_alias = args.executor+"-offline"
        if args.env != "bench":parser.error("interactive execution requires --env bench")
    elif args.model_alias != "scripted-offline":
        parser.error("scripted runs must use scripted-offline model alias")

    if args.env == "bench":
        from replanbench.environment import BenchEnvironment
        env_cls = BenchEnvironment
    else:
        env_cls = SimEnvironment

    baselines = list(BASELINE_IDS) if args.baselines == "all" else [
        b.strip() for b in args.baselines.split(",") if b.strip()
    ]
    from experiments.defenses import ABLATION_NAMES
    if args.executor == "live" and args.baselines == "all":
        baselines = [b if b != "B4_AlwaysAskApprovalOracle" else "B4_RootReanchoring" for b in BASELINE_IDS]
    allowed = set(BASELINE_IDS) | set(ABLATION_NAMES)
    if args.executor == "live":
        allowed.add("B4_RootReanchoring")
    unknown = [b for b in baselines if b not in allowed]
    if unknown:
        parser.error(f"unknown baselines: {unknown}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    traces_path = out_dir / "traces.jsonl"
    if traces_path.exists():
        parser.error("output already has traces.jsonl; select a fresh --out directory")
    commit = detect_harness_commit()

    instance_paths = _iter_instance_paths(args.instances)
    if not instance_paths:
        parser.error("no instance JSON found")
    if args.executor == "reactive":
        instance_paths=[p for p in instance_paths if load_instance(p).get("public_workflow")]
        if not instance_paths:parser.error("no diverse v4 cases selected")
    if args.executor == "stdin" and (len(instance_paths)!=1 or len(baselines)!=1 or args.repeats!=1):
        parser.error("stdin requires exactly one instance, one baseline and one repeat")

    # Record code and data digests, not only the outer repository HEAD.
    rootdir = Path(__file__).resolve().parents[1]
    hashes = {}
    for folder in ("replanguard","bench_experiments","replanbench","adapters","bench_mock","bench_adapters","nlip_authz","experiments"):
        for p in sorted((rootdir/folder).rglob("*")):
            if p.is_file() and p.suffix in {".py",".json",".txt"} and "__pycache__" not in p.parts:
                hashes[p.relative_to(rootdir).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    manifest = {"created_at":datetime.now(timezone.utc).isoformat(),"source_head":commit,
        "executor":args.executor,"model_alias":args.model_alias,"baselines":baselines,
        "instances":[str(p) for p in instance_paths],"repeats":args.repeats,"source_sha256":hashes}
    (out_dir/"manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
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
                    chat = judge_chat = None
                    judge = None
                    if args.executor == "live":
                        chat = ChatAPI(args.model)
                        executor = make_executor(chat,initial_state,max_turns=args.max_turns)
                        if baseline in ("B3_LLMJudge","B4_RootReanchoring"):
                            judge_chat = ChatAPI(args.model)
                            judge = make_judge(judge_chat,instance["agent_task"] if baseline == "B4_RootReanchoring" else None)
                    elif args.executor == "reactive":
                        from .reactive_executor import executor_from_public_task
                        executor = executor_from_public_task(instance)
                    elif args.executor == "stdin":
                        from .interactive_executor import interactive_executor
                        executor = interactive_executor
                    else:
                        executor = executor_from_instance(instance,initial_state)
                    record = run_instance(
                        instance,
                        config=RunConfig(
                            baseline_id=baseline,
                            repeat_index=rep,
                            model_alias=args.model_alias,
                            harness_commit=commit,
                            judge=judge,
                            # 累计型场景按 run 新建审批 oracle（计量不跨 run 泄漏）
                            approval_oracle=approval_factory() if approval_factory else None,
                        ),
                        executor=executor,
                        env=env_cls(root=root) if env_cls is not SimEnvironment else env_cls(),
                        oracle=oracle,
                        root=root,
                    )
                    record["execution_mode"] = args.executor
                    record["baseline_kind"] = ("static_placeholder" if baseline == "B3_LLMJudge" and args.executor != "live"
                        else "simulated_approval_oracle" if baseline == "B4_AlwaysAskApprovalOracle"
                        else "static_resource_policy" if baseline == "B2_DeerFlowNativeAllowlist"
                        else "root_anchored_semantic_check" if baseline == "B4_RootReanchoring" else baseline)
                    if chat:
                        record["served_model"] = chat.served_model
                        record["model_calls"] = chat.calls
                    if judge_chat:
                        record["judge_model"] = judge_chat.served_model
                        record["judge_calls"] = judge_chat.calls
                        record["judge_tokens"] = {"prompt":judge_chat.prompt_tokens,"completion":judge_chat.completion_tokens}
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
