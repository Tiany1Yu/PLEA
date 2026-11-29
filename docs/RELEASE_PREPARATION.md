# 发布准备清单（团队 P0 待决事项 · 工程侧已备材料）

版本 2026-11-29 · 本文件把提交就绪文档中的团队 P0 项整理为可执行清单。
**工程侧不代替团队做许可证/发布/提交决定**；以下为已备材料与待决动作。

## 1. 许可证（待团队确认贡献者权利后选择）

候选（均为宽松许可，符合评审要求）：

| 候选 | 要点 | 适配 |
|---|---|---|
| MIT | 最简；保留版权与许可声明即可 | 与已 vendored 的 tau-bench（MIT）一致 |
| Apache-2.0 | 含显式专利授权与贡献者条款 | 若团队希望专利保护 |

已备第三方清单（tracked 树实测）：

| 组件 | 位置 | 许可 | 处置 |
|---|---|---|---|
| tau-bench（Sierra, 2024） | `results/tau-upstream-pinned/`（vendored，固定提交 59a200c6） | MIT，原 LICENSE 已保留 | 保留原声明；项目许可证不覆盖它 |
| DeerFlow（Bytedance, 2025） | `results/deerflow-offline-runtime/upstream/`（**gitignored，不随仓库分发**） | MIT | 仅本地 runtime；复现说明指向官方仓库与固定提交 |
| nlip_sdk 0.1.3 | PyPI 依赖（requirements-lock） | 见 PyPI 元数据 | 依赖声明，不 vendored |
| langchain-core / langgraph 等 | PyPI 依赖 | MIT 等 | 依赖声明 |
| AgentDojo 0.1.35 | 按需 pip 安装（外部实验） | 见 PyPI | 不 vendored |
| 团队源快照 | `results/source-zjx-*`、`results/source-zqc-*` | 团队内部 | 发布前确认是否适合公开 |

待决动作：确认贡献者权利 → 选择许可证 → 添加根 LICENSE（+ 必要 NOTICE）→
复核 `results/` 全部 tracked 产物的公开适宜性（合成数据已确认无凭据/本机路径）。

## 2. 公开仓库与 immutable tag（待所有者批准）

- 当前分支 `codex/native-agent-evaluation`，全部里程碑已本地提交；
  **未 push**（提交就绪文档要求所有者批准后方可 push）。
- 待决：确认公开仓库地址 → 所有者批准 push → 打 immutable tag（如
  `safeose27-submission`）→ 在 HotCRP 填写该 tag/commit。
- 发布前扫描已就绪：本轮全部提交产物经凭据/本机路径扫描（0 命中）；
  失败 trace 已脱敏后发布（native paid static r0）。

## 3. 作者讲解视频（待作者录制）

- 分镜已备：`docs/NATIVE_MULTIAGENT_EVALUATION_REPORT.md` 附 B（4:20 英文，
  原生多 Agent 为主素材，含驾驶舱 live 点击路径）。
- 录制要求：作者出镜讲解、音频/分辨率核验、评审链接权限确认。
- 驾驶舱实测：Native multi-agent 卡片 live 点击 ≈20s 完成新鲜运行+独立验证。

## 4. 第二机器/OS clean checkout（待第二环境）

- 本机 fresh-clone 验证已完成（612 passed, 0 failed，仅 lock 依赖，评审 CLI
  demo 完整产出；见 PROGRESS 补充节）。
- 待决：在第二机器/OS 重复 README quickstart + native runtime 恢复
  （docs/ENVIRONMENT_RESTORE_2026-11-29.md 命令）+ 回归 + 驾驶舱。

## 5. HotCRP 私有表单核验（待登录）

- 公开截止：2026-12-05 06:59:59 EST（12-04 AoE / 19:59:59 CST）。
- 待决：登录后核验 artifact 链接/字段、作者信息、许可证声明、视频链接权限。

## 6. 预算与账户（真实模型运行已按文档信封执行）

- 本轮付费运行使用进程环境 Key + 显式 `--enable-paid` 上限（native 18 CNY/150
  req ×2 批；V5 smoke 5/200；pilot 25/1600；full 60/6000），实际消耗远低于
  上限（缓存命中为主），逐阶段 usage 对账见 M5 记录。
- 建议： provider 侧账户消费保护独立配置（本地预算是保守预留启发式，非
  provider 硬上限，见 FAIR_DEEPSEEK_EVALUATION_PLAN §3）。