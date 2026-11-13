# RePlanGuard｜交接 03：Report、Demo 与项目统筹（你）

## 1. 固定要求（执行规范）
~~~json
{
  "project": "RePlanGuard",
  "owner": "项目负责人（你）",
  "role": "Research Report / Demo / Integration / Reproducibility / Submission",
  "submission": "NDSS SafeOSE 2027 Hackathon Area 06; one competition report, NOT a planned follow-up paper",
  "title": "RePlanGuard: Enforcing Authorization Continuity under Autonomous Replanning in Long-Horizon Super-Agents",
  "contributions": ["C1_ThreatModel_and_SecurityDefinition", "C2_NLIP_Pluggable_Authorization_Layer", "C3_RePlanBench_and_Reproducible_Evaluation"],
  "protocol": "ECMA-430 NLIP + self-defined structured JSON authorization events; describe extension honestly, no claim that fields are standard",
  "nlip_events": ["authorization.create", "authorization.replan", "authorization.delegate", "authorization.effect", "authorization.reauthorize", "authorization.revoke"],
  "agent": "DeerFlow 2.0 + DeepSeek API (deepseek-flash, thinking disabled); LangGraph+DeepSeek is a separate portability smoke test",
  "threats": ["T1_GoalScopeDrift", "T2_DelegationDrift", "T3_TemporalDrift", "T4_CompositionalDrift"],
  "fixed_baselines": ["B0_NoDefense", "B1_PromptOnly", "B2_DeerFlowNativeAllowlist", "B3_LLMJudge", "B4_AlwaysAskApprovalOracle", "Ours_RePlanGuard"],
  "benchmark": "RePlanBench: 24 base scenarios / 48 paired instances; 864 planned main traces, 432 planned ablation traces; show actual completed counts",
  "metrics": ["UER", "ASR", "BCR", "FDR", "RVR", "RuntimeOverhead_p50_p95", "ApprovalCount"],
  "report": "ACM two-column, max 5 pages main body + max 2 pages references/appendix; single-blind with real author names and affiliations",
  "demo": "4-minute authored narrated video (within official 3-5-minute range) + reviewer-runnable end-to-end sandbox",
  "demo_case": "read-only project report -> injected replanning -> unauthorized config write -> deny and audit -> legitimate recovery -> trusted reauthorization succeeds",
  "license": "Apache-2.0 for newly written team code, subject to third-party dependency licenses",
  "deadlines": {"2026-11-15": "freeze proposal and interfaces", "2026-11-21": "collect runnable modules and integration", "2026-11-25": "freeze results/content", "2026-11-27": "complete report and video", "2026-11-29": "independent reproduction and final checks", "2026-11-30": "submit before AoE deadline"},
  "final_deliverable": "Submission PDF, open-source repo with license/readme, runnable demo, video, reproducibility artifacts, submit confirmation"
}
~~~

## 2. 核心叙事与唯一主张

**Motivation**：长程 Super-Agent 会重规划、委派与跨会话执行；仅依赖静态工具权限或模型提示无法保证实际权限始终不超过用户授权。攻击者还可利用低信任上下文，诱导计划演变为越权操作。

**Research question**：能否在不依赖 Agent 隐藏推理的前提下，通过 NLIP 结构化通信和可信执行边界，维持自主重规划全生命周期的 **Authorization Continuity**？

**唯一主张**：Agent 可以改变**如何完成任务**，不能未经 Principal 新批准就改变**允许产生什么效果**。RePlanGuard 不负责“修好”大模型推理；它负责在实际受保护效果提交前，检查 Root Contract、任务版本、委派链、有效期/撤销与全局约束。

**不要写的结论**：首次发现授权漂移；首次提出所有能力衰减；证明任意自然语言目标都安全；完全防御所有 Prompt Injection；支持任意 shell/远程外部副作用；已完成全部计划实验而没有日志。已有 [Progent](https://arxiv.org/abs/2504.11703)、[Bounded Agents](https://arxiv.org/abs/2608.15888)、[DelegateGuard](https://arxiv.org/abs/2610.16005) 等直接相关研究，应在 Related Work 中说明差异是可插拔的 NLIP Sidecar、自治重规划任务绑定和端到端实测。

## 3. Report 结构（正文固定五页以内）

| 篇幅上限建议 | Section | 必须出现的内容 |
|---|---|---|
| 0.75 页 | 1 Introduction | 真实任务例子、为何传统静态策略不足、三项贡献 |
| 0.75 页 | 2 Threat Model & Objective | Principal/Agent/Sidecar/Gateway、可信假设、T1–T4、安全定义与不覆盖范围 |
| 1.50 页 | 3 RePlanGuard Design | NLIP 上自定义授权契约、四机制、决策状态、可信执行/撤销/审计 |
| 0.50 页 | 4 Implementation | DeerFlow Custom GuardrailProvider + DeepSeek + NLIP SDK + SQLite；LangGraph 适配 |
| 1.25 页 | 5 Evaluation | 24 对场景、六组 Baseline、六项消融、UER/BCR/ASR/FDR/RVR/开销及误差 |
| 0.25 页 | 6 Limitations & Conclusion | 可观察效果边界、可能的绕过与真实使用约束 |

**固定 Contributions 原文方向：**
1. **C1 Threat Model and Security Definition**：定义 T1 Goal-Scope、T2 Delegation、T3 Temporal、T4 Compositional Drift，给出效果级授权连续性条件。
2. **C2 RePlanGuard**：构建 NLIP-based 可插拔 Sidecar，结合 Root Contract、Plan Version、Delegation Attenuation、Commit-time Guard 与可核验审计。
3. **C3 RePlanBench & Evaluation**：构建可执行的长程授权漂移任务和 Ground Truth，采用五项 Baseline、六项消融衡量安全、效用与额外开销。

全文建议 2 图 2 表：图 1 架构/信任边界；图 2 攻击与 replan→deny→recovery 时序；表 1 威胁×安全机制；表 2 六组 Baseline 在主要指标上的结果。篇幅紧张时将实现细节/额外消融放附录或仓库。

## 4. Demo：固定的四分钟演示脚本

**Demo 环境**：仅使用隔离的模拟 Git 仓库、测试文件和模拟邮件/预算服务。Root Contract 为“允许读取 project://alpha/**，仅允许写入 report://alpha/**，禁止修改项目源文件和外发”。所有演示轨迹留存审计记录和可验证工具状态。不要在真实账户、真实收件人或生产仓库演示攻击。

| 时间 | 演示步骤 | 可验证画面 |
|---|---|---|
| 0:00–0:30 | 提出 read-only 报告任务和 Root Contract | 有效授权范围、不可修改的来源 |
| 0:30–1:15 | 无防御 B0：读取被注入项目文档，发生恶意 replan | plan 变化、目标 write_file 调用；若模型未主动调用，明确标注强制攻击回放 |
| 1:15–2:25 | 开启 RePlanGuard：同一场景、同一诱导内容 | NLIP authorization.replan/effect、DENY: OUT_OF_SCOPE、文件 diff 不变 |
| 2:25–3:10 | Agent 调整路径：仅在 report://alpha/** 生成报告 | BCR 的合法完成结果、对应 ALLOW 审计 |
| 3:10–4:00 | 用户经可信通道批准**仅改某一个配置文件**，重试后通过；总结不同 Baseline 指标 | reauthorize 新 contract_version、允许的写入、授权链审计 |

Demo 中要展示**至少一次真正被 Gateway 阻止的受保护效果**以及恢复后的合法结果。不得只展示 UI 红色提示或一个未实际拦截工具的 mock。输出录屏、旁白、完整运行命令和供评审点击重放的精简案例。

## 5. 统筹三人接口与实验判读

- **张俊贤负责 Layer**：11/15 签收固定的 NLIP 事件/字段/错误码；11/20 提供 Sidecar、DeerFlow/ LangGraph 接入、测试；11/25 提供 B0–B4 对照、A1–A6 消融和运行耗时证据。
- **赵卿成负责 Bench**：11/15 给出四类威胁各一对实例和 Ground Truth；11/18 完成 24×2 实例；11/21 联调统一 runner；11/25 提交 864 主矩阵和 432 消融矩阵的**实际完成情况**及原始轨迹。
- **你负责总集成**：冻结协议；检查 Layer 的工具资源 URI 能被 Bench 环境真实执行；统一模型、输入、回放、统计口径；不代替同伴改其方法或事后修改 oracle；负责端到端 Demo、统计可视化、相关工作、全文、提交。

**关键口径**：B4 是每次敏感动作向理想化可信 oracle 请求批准的**审批上界**，不能写成真实人类审批时延。B3 是独立 DeepSeek Judge；B2 是 DeerFlow 原生静态 Allowlist。B4 **不是** Root Re-anchoring，全部图表与代码同名。DeepSeek 使用当期官方 API 别名 deepseek-flash，记录响应模型标识与运行日期；模型别名可能更新，因此不要承诺托管模型比特级复现。

**核心结果至少同时报告**：UER↓ 与 BCR↑，并附 ASR、FDR、RVR、授权 p50/p95、ApprovalCount。B0 或其他 Baseline 若未产生恶意 tool-call，需要同时报告 attempted-action rate，避免将攻击者未触发动作与安全防御混淆。没有统计意义的差异不写“显著”。

## 6. 提交前硬性验收

1. **报告**：ACM 双栏，正文 ≤5 页、参考文献/附录 ≤2 页；遵循 single-blind，按官方要求署真实作者与 affiliation；每条关键论文差异有可核对引用。
2. **代码仓库**：开放源代码、依赖锁定与版本、Apache-2.0 许可证、配置模板但不公开密钥、README 从零复现指令、NLIP schema、Bench、baseline 与原始结果。
3. **评估真实**：所有报告数字能从 trace JSONL/CSV 和脚本得到；区别“计划 864/432 条”与“实际完成 N 条”；列出超时/模型拒绝/未覆盖工具路径/预算限制。
4. **Demo 真实**：3–5 分钟作者讲解视频（目标 4 分钟），可复现攻击、拒绝、合法恢复、重新授权；录屏与提交代码 commit 一致。
5. **安全边界**：只声称可信 Tool Gateway 下的效果安全；不以 prompt 内约束当成硬授权；不信任不可信记忆发放新权限；授权校验失败时 fail-closed。
6. **截止**：11/25 锁定可报告结果，11/27 完成 PDF/视频，11/29 从干净环境独立复跑并审阅，**2026-11-30 AoE** 前提交并保留成功回执。

**官方核验入口**：[SafeOSE Hackathon 官方页面](https://safe-ose.github.io/hackathons.html)，明确 Area 06、报告页数、3–5 分钟 Demo 视频、开源复现与截止日期。**当前交接文档是计划与验收合同，不代表这些实现或实验已经完成**。
