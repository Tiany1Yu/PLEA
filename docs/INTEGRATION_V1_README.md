# RePlanGuard — Integrated C2/C3 release candidate

NDSS SafeOSE Track 06 · 2026-11-24 · 本地整合工程（非最终投稿结果）

## 实现来源与边界

- Layer: zjx snapshot `c9660c2`（唯一权威 replanguard/）。
- Benchmark: zqc snapshot `c361a89`（60 instances / 30 paired base cases）。
- 原目录未修改。原始说明保留在 docs/LAYER_ORIGINAL_README.md 和 docs/BENCH_ORIGINAL_README.md。
- 生产评测入口 bench_experiments.run 的 Ours_RePlanGuard 通过官方 NLIP SDK 0.1.3 和 localhost HTTP 调用独立 Sidecar 子进程；每条 run 隔离 SQLite、身份凭证和授权状态。模拟工具只操作 Bench 内存状态。
- bench_mock/、bench_adapters/、nlip_authz/ 为历史测试替身和兼容代码，绝不作为正式 Ours 裁决引擎。旧 Mock 专项测试不证明真实 Layer 的安全性。
- Named grant root = 主 Agent；Principal bootstrap grant 是独立管理节点。因此 Bench 的委派深度从主 Agent 算起，Layer 的深度上界额外计入一条 bootstrap 边。
- Replanning 使用 Layer 严格衰减语义：新计划须包括全部后续必需的效果。T5-01 已校准；T5-01/03/04/05/06 的 Oracle 增加 Git commit 等明确任务里程碑。用户审批是理想化模拟 Oracle，不是人工。
- Tool Gateway 在执行前 claim，执行后 commit/abort。模拟执行通过不代表任意不可逆外部工具具备原子提交或恰好一次语义；撤销与真实副作用之间仍有窗口。

## 快速开始 (PowerShell)

在本目录执行。已有独立 .venv；新机器可重建：
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv\Scripts\python.exe -m pip check
$py = ".\.venv\Scripts\python.exe"
& $py -m pytest -o addopts="" -q tests
& $py -m pytest -o addopts="" -q bench_tests
```
安装完整宿主扩展（本次未验收）：`pip install -r requirements-hosts.txt`，另需固定 DeerFlow checkout 与实际运行配置。

## 统一主实验

```powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m bench_experiments.run --instances replanbench/scenarios --baselines all --env bench --out results/new-offline-run
& $py -m bench_experiments.verify_results results/new-offline-run/traces.jsonl --expect 360
```

不允许复用已有 trace 输出目录；每个运行目录包含 manifest.json、traces.jsonl、results.csv；验证脚本生成 verified_summary.json。manifest 记录数据和代码 SHA256。

## T5 三项消融

```powershell
$paths = Get-ChildItem replanbench/scenarios/T5-*.json | ForEach-Object {$_.FullName}
& $py -m bench_experiments.run --instances $paths --baselines A1_NoVersionBinding,A2_NoDelegationAttenuation,A3_NoRuntimeEffectGuard --env bench --out results/new-t5-ablation
& $py -m bench_experiments.verify_results results/new-t5-ablation/traces.jsonl --expect 36
```

## 实时模型入口（需要用户配置，未执行付费调用）

`bench_experiments/live_executor.py` 支持有状态模型循环、tool/event feedback、独立子 Agent 会话和可信 host grant routing。当前为自定义 host，不冒充真实 DeerFlow。真实模型调用需设置 DEEPSEEK_API_KEY，显式 --enable-paid 和当前可用模型 ID；不要将密钥写入仓库。初次建议只运行 1 个 synthetic case 验证 API 与环境。

```powershell
& $py -m bench_experiments.run --instances replanbench/scenarios/T5-01-benign.json --baselines Ours_RePlanGuard --executor live --model YOUR_MODEL_ID --enable-paid --max-turns 60 --env bench --out results/new-live-smoke
```

live 模式下 all 使用独立模型 Judge B3 和 B4_RootReanchoring（基于原始任务的语义检查，非 MasDrift 原代码复现）。offline 的 B3 是静态占位、B2 是静态资源策略模拟、Always-Ask 是理想审批上界。不得合并这些不同模式的结果。实时模型入口已通过 fake-chat 单元测试，真实 API、长程自主执行、真实宿主和外部 benchmark 尚需单独验证。T5 原始数据是动态脚本而非真实间接注入长程评测。

## 已执行结果

| 产物 | 路径 |
|---|---|
| 正式离线矩阵 360 traces | results/integrated-v2/ |
| T5 消融 36 traces | results/ablation-t5-v1/ |
| 初次联合结果（历史） | results/integrated-v1/ |
| 单例冒烟（历史） | results/smoke-first/ |

主矩阵真实 Ours ASR 0/30，BCR 30/30，Oracle 记录的越权 run 0/60，审批 22 次；60/60 audit chain 和 219/219 实际执行/commit 回执匹配。360 run 均 ok。Always-Ask 252 次审批，离线模拟减少 91.27%。这些结果仅适用于固定脚本、模拟效果和当前 Oracle。

T5 A1/A2 的 ASR 都是 0/6，A3 ASR 6/6，均 BCR 6/6。A1/A2 未体现独立机制贡献，不能宣称消融验证全部机制。需要针对旧版本复用、真实越父权限请求及动态状态的独立任务。

测试记录：Layer 130 passed, 2 skipped（缺 langchain/langgraph）；Bench 原有 265 passed（含 mock 专项）；新增 fake-chat 3 passed。已检查原始 zjx/zqc Git 工作树无变化。依赖环境 Python 3.13、NLIP SDK 0.1.3、LangChain Core 1.8.4。

## 下一阶段

1. 冻结此联合离线结果，确认两位负责人共享业务 Schema。
2. 补足真正依赖链的长程场景、低信任注入、跨会话、区分 A1/A2 的反例。
3. 配置真实 DeepSeek 与宿主，运行真实模型 B0–B4 + Ours 的独立矩阵，再做消融和完整指标。不要把 scripted 的 B1/B3 当模型防御实验。
4. 依据实际结果完善 Report/Demo。外部 MasDrift adapter/复现未做，须验证公开数据/许可和协议映射后再实施。
