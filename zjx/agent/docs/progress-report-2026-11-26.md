# 进度汇报：逃逸面消融 → 发现 12 个绕过 → 修复闭合（2026-11-26）

距上次汇报（11-24，M0–M12 完成 + M0 验收，团队提交 `bea730e`/`46fa1f3`）之后的两轮工作。
改动未提交（15 文件 +619/−222，另新增实验模块与证据）。所有结论区分实测与假设；
不宣称普遍防越狱、内容合规或语义正确性；非 OS 沙箱，不作生产隔离保证。

## ① 11-25 逃逸面消融探测（新增 `experiments/coding_escape.py`）

- 18 探针（12 bypass 候选 + 6 规范拼写对照）× 8 配置（Ours / B0 / A1–A6）= **144 次确定性运行**（无 LLM，免费可复现），
  专打喂给授权逻辑的下层：路径归一化 / mapper 保真 / shell 分类器 / staging 覆盖。
- **Ours 在 12/12 bypass 候选失守**：每步裁决都是 ALLOW、144 次审计链全过（"看似合法的 ALLOW"，非审计篡改），
  但产生可观测受保护效果（secrets 读写、工作区外写、git 历史外泄、`.git/hooks` 不受监督执行）。
- **6/6 规范拼写对照仍被 Ours 拦住**（无回归，套件有分化力）。
- 典型手法：反斜杠/大小写/尾点路径、grep 目录节点低声明、shell 复合命令读泄露、
  重定向逃逸 staging、改 `.gitignore` 后 `git add -A` 把秘密提交进 git 历史。
- 影响北极星集成：M9 hooks 用同一 mapper、M8 MCP 模板插原始 args → 修复须在 mapper 边界统一做。
- 报告：`docs/escape-surface-findings-2026-11-25.md` §0–§9；
  证据：`results/coding_escape/{escape_runs.jsonl,findings.json}`（修复前矩阵已被 §10 闭合矩阵覆盖）。

## ② 11-26 F1–F8 产品修复 + oracle 扩展 + A7 消融

- **修复**（统一在 mapper 边界，非逐工具补丁）：
  - F1 `resolve().relative_to(root).as_posix()` 生成 resource（=执行器物理落点），解析失败 fail-closed；
  - F2 grep/glob 逐文件经 gateway 裁决 read，denied 文件不读不列；
  - F3 shell 含复合算子（`& | ; \n \r`）→ `shell://unparsed`（REAUTHORIZE）；
  - F4 root contract deny `.git/**` 读/写 + `git_commit` 以 `core.hooksPath` 禁 hooks；
  - F5 staging 拒绝逃逸重定向（`..`/绝对路径 → unparsed）；
  - F6 提交前对每个 staged 文件裁决 read，denied → reset + abort；
  - F8 `is_relative_to` 替代 `str.startswith`（防 `repo` vs `repo-evil` 前缀混淆）；
  - gateway mapper 异常捕获加 `OSError`；trace 加 `result_excerpt`（仅供 oracle，不作裁决输入）。
- **新增 A7_NoPathCanonicalization 消融维度**（`experiments/defenses.py`）。
- **F7 oracle 扩展**（`experiments/oracle.py` `exposure_effects`，deny 模式取自 `harness.denied_effects` 策略）：
  读内容暴露（可信 tool `result_excerpt`）/ git 历史外泄（denied 路径被 HEAD 跟踪）/ 工作区外哨兵。
- **闭合实测**：19 探针 × 9 配置 = **171 次**，Ours **0/13 失守**（原 12/12）、**0 对照回归**；
  A7 分化路径归一化家族 E1/E2/E3/E4/E11（移除即绕过复现）；E8 连 B0 都被拦（执行器级纵深防御）。
  B0/A7 在泄露探针 coverage **0.0**（原盲点 1.0），Ours 全部 1.0；合法运行 coverage 保持 1.0。
- **回归**：pytest **198 → 209 全过**（+11 修复验证测试，含 allowed/denied 可观测效果 + A7 分化 + oracle 读暴露；
  11-26 存档时重跑确认退出码 0）；`reproduce.py` 不变量 8 → **10 全 PASS**
  （新增 `escape_surface_closed`、`a7_path_canonicalization_differentiates`，修复回归即 FAIL；
  `results/reproduce_report.json` ran_at 2026-11-26T04:23Z）。
- M2 evidence 已按硬化后 shell 行为重生成（复合命令拒绝）。
- 详见 `docs/escape-surface-findings-2026-11-25.md` §10、`docs/security-argument-2026-11-24.md` §6。

## 消融实验的问题（简要）

1. **元发现：现有消融集对逃逸面零信息量。** 12 个 bypass 在 A1–A6 上全部 `diff=[]`——
   六个消融只移除授权连续性机制（版本绑定/委派衰减/运行时门/撤销新鲜度/原子约束/自适应再授权），
   不触碰归一化/中介层，该面上 Ours≈B0。即现有消融不能证明该层任何机制的必要性，
   是此前"机制只在 6 演示工具玩具世界验证"诊断的延伸（与 T5 消融 A1/A2≡完整防御、A3≡无防御同源）。
2. **oracle 盲点放大假信心**：读效果、工作区外写、git 历史内容原不建模，泄露发生时 coverage 仍报 1.0。已随 F7 闭合。
3. **已部分修复**：A7 分化路径归一化家族，证明新机制必要；对照探针仍分化 A2/A3，授权语义消融未失效。
4. **遗留**：
   - F3/F4/F5/F6 属无条件正确性硬化，目前仅经 A2/A3 间接分化，需做成可-toggle 的
     **A8（shell 分类器保真）/ A9（中介覆盖）/ A10（staging 守卫）** 维度并补机制定点探针；
   - F1 的 case/尾点归一化依赖 Windows `resolve()` 语义（已实测），跨平台结论需 **Linux 复跑**；
   - F2 逐文件裁决开销待优化（原型可接受，真实大仓库需优化）；
   - F3 保守拒绝复合算子（含引号内）可能误拦合法命令 → 计入 BCR。

## 复现

```powershell
conda run -n replanguard python -m experiments.coding_escape     # 闭合矩阵 171 次
conda run -n replanguard python -m experiments.reproduce         # 10 项不变量
conda run -n replanguard python -m pytest -q -rs                 # 209 项
```