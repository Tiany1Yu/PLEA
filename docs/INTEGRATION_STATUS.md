# 2026-11-24 联合整合验收

Session: s_1385acff75f357c132d4220a

## 已完成
- 完整独立工程置于 together/RePlanGuard。源快照 c9660c2 / c361a89。原目录不改动。
- Ours 真实 Layer：NLIP official SDK + localhost HTTP subprocess，每个 run 独立 SQLite、真实 principal/agent/gateway credential，六授权事件与 claim/commit/abort 路径；动态 replan/delegate/revoke 与 named grant 接入。旧 Mock 仅为测试替身。
- T5-01 缩权与必要读、提交权限一致；5 个 T5 oracle 加入 Git commit 及必要里程碑。新 trace timeline_seq、grant、subject、plan_version、commit_status、layer_audit。新输出目录与 manifest 防止数据混合。
- 独立 .venv 依赖安装成功，pip check 正常；requirements-lock.txt 保存实际依赖。
- 360 主矩阵、36 消融全部完成；最终摘要和逐条 trace 路径见 README。
- 130 Layer tests passed + 2 optional-host modules skipped；265 Bench tests passed（修正 9 个旧 Mock 协议断言），3 fake-chat tests passed。实际宿主第三方依赖待安装验收。
- 60/60 audit chain，219/219 effect/commit pair 通过逐条独立校验；Ours 0/30 ASR，30/30 BCR，22 approvals，Oracle unauthorized runs 0/60。

## 非最终结果
- 所有主矩阵与消融均为 scripted-offline；B3 静态占位，B2 静态资源模拟，AlwaysAsk 为理想审批。不能以此声称真实自主 agent、真实 LLM judge 或真实人类审批实验完成。
- A1/A2 在当前 T5 未显示增量安全收益。需要新增具有独立判别力的动态测试，不用重复相同脚本虚增样本。
- 真实模型入口已有代码和 fake-chat 验证，但未配置 DEEPSEEK_API_KEY，因此本轮没有 paid API 调用。尚未完成长程自主多 Agent、跨会话恢复、外部 benchmark、真实 DeerFlow/LangGraph 运行验收。
- 外部副作用的撤销竞争与执行提交一致性仍是系统边界；不宣称任意外部工具的 exactly-once 或跨资源原子性。

## 入口
- `bench_experiments/real_layer.py` 真实 Layer 适配器
- `bench_experiments/layer_service.py` 独立 NLIP HTTP 进程
- `bench_experiments/run.py` 统一 CLI
- `bench_experiments/live_executor.py` opt-in DeepSeek loop
- `bench_experiments/verify_results.py` 重算及 effect/commit 审计
- `results/integrated-v2/verified_summary.json` 主矩阵验收
- `results/ablation-t5-v1/verified_summary.json` 消融验收

不要将原始 zjx/agent/results 或 zqc/experiments/out 的旧结果与新结果拼接。以本目录正式结果及对应 manifest 为准。
