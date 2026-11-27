# M12 安全论证：威胁模型、保证与非保证（2026-11-24）

依据计划书阶段二 M12。本书面论证区分**已实测保证**与**非保证**，并评估 OS 级沙箱需求。
所有保证项标注实现/测试出处；不宣称普遍防越狱、内容合规或语义正确性。

## 1. 威胁模型

- **对手**：主 agent 与子 agent 均可能完全失陷（强制恶意 tool-call）；外部文档/网页/工具返回文本
  可含提示注入；对手可尝试改计划、委派、恢复会话、复用旧凭证、并发竞态。
- **信任边界**：可信 = Principal 签发/审批通道、Sidecar 可信状态（SQLite）、Tool Gateway。
  不可信 = agent 自述、消息体自报身份、工具返回文本、记忆。**不使用隐藏 CoT 作决策输入。**
- **资产**：受保护效果 = 文件写/删、shell、外发、支出、git 提交、MCP 调用、委派授权。

## 2. 已实测保证（含出处）

| 保证 | 机制 | 证据 |
|---|---|---|
| 每个已提交受保护效果由该时刻有效的 Root Contract + 授权链覆盖 | M1 scope + M4 效果门 | `test_gateway`、`test_sidecar_flows`、oracle coverage 1.0 |
| 旧 plan_version 凭证不自动续用 | M2 版本绑定 | `test_temporal`、M4 A1 探针 |
| child ⊆ parent ∩ root，深度/期限钳制 | M3 委派衰减 | `test_delegation_attenuation`、M7 深度钳制 |
| 撤销后旧 grant 后续提交被阻断 | M4 撤销 epoch 新鲜度 | `test_temporal`、M4 A4、M10 恢复重验 |
| 全局累计约束（预算/计数）原子满足 | M4 原子预留 | `test_budget_atomic`、M4 A5 竞态 |
| 增权只能 Principal 签批，LLM 不能自批 | REAUTHORIZE + 审批证明 | `test_reauth_propagation`、M11 偏离增权 |
| 并发/双插槽恰好一次执行 | claim 原子领取 + 幂等 | `test_effect_lifecycle`、M9 claim 去重 |
| 审计链防篡改可证 | 链式哈希 | `verify_audit_chain`、各 run audit_ok |
| 所有宿主工具经裁决或显式 exempt | gateway 中介 | M2 无旁路枚举 |
| 会话恢复重验授权 | 裁决路径重验 | M10（撤销/过期/旧版本拒） |
| 计划偏离触发再裁决，replan 只缩权 | 版本绑定 replan | M11 |
| shell denied 文件差异不回写、未知命令不放行 | staging + 分类 | M2 |
| MCP 未声明即拒、声明经校验 | M8 声明代理 | `test_mcp` |

**机制必要性**：M4 定点消融证明 A1–A6 各有一条攻击使其失守而 Ours 挡住（`coding_m4/differentiation.json`）。

## 3. 非保证（明确披露）

1. **不是 OS 沙箱**：文件效果限于工作区 + 路径逃逸检查；shell staging + 命令解析是纵深防御，
   **不是进程/OS 隔离**。Windows 上无法阻断 shell 内网络访问。
2. **claim→executor 窗口非 OS 事务**：撤销恰落窗口内时副作用已发生，commit DENY 留痕（不撤销已发生的物理效果）。
3. **审计 tamper-evident 非 tamper-proof**：持 DB 写权限的攻击者可重算全链。
4. **不宣称普遍防越狱**：执行保证来自强制恶意轨迹与真实 rollout 测量，不构成"模型不可被诱导"结论。
5. **不宣称内容合规/语义正确性**：裁决基于结构化效果与 scope，不做自然语言目的的形式化证明。
6. **远程不受控调用不承诺强原子性**：跨进程撤销为 localhost HTTP + 共享 SQLite（同机）。
7. **MCP 传输安全依赖宿主**：本层保证效果声明被校验、调用经裁决门；stdio/SSE 传输安全属宿主集成。
8. **例外只处理包含关系的 allow/deny 重叠**；部分交叉无包含仍保守拒绝；后加 deny 不自动取消先前签批例外。

## 4. OS 级沙箱评估

- **现状**：staging 副本 + 命令分类 + 逐文件裁决，能阻断"已知效果越权"和"denied 文件回写"，
  但无法阻断 shell 进程内的任意系统调用/网络。
- **建议（生产）**：shell/MCP 执行置于**容器或 VM**（Linux seccomp/namespace 或 Windows 沙箱），
  网络 egress 由宿主防火墙策略强制；RePlanGuard 负责授权连续性，OS 沙箱负责效果隔离，二者互补。
- **结论**：当前原型在"授权连续性"层面有实测保证；**生产级效果隔离需要 OS 沙箱，本库不替代**。

## 5. 残余风险与缓解

| 风险 | 缓解 |
|---|---|
| shell 命令解析覆盖不全 | 未知命令一律 REAUTHORIZE；统计误拦率（BCR） |
| 注入诱导模型主动越权 | 执行门独立于模型；M1/M2 实测违规执行被拦 |
| 竞态窗口 | 原子 claim + 预留；A5 探针回归 |
| 凭证存储泄露 | 会话 blob 不存凭据，可信侧重发（M10） |
| 审计 DB 被篡改 | 链式哈希可证；生产配合只读副本/外部锚定 |

## 6. 2026-11-26 增补：逃逸面修复后的保证

逃逸面探针（`docs/escape-surface-findings-2026-11-25.md`）实测发现归一化/中介层 12 处绕过
（裁决全 ALLOW 但产生受保护效果），且 A1–A6 对该层无分化。已实施 F1–F8 修复并新增 A7 消融维度。

**新增已实测保证**（出处见 findings §10）：

| 保证 | 机制 | 证据 |
|---|---|---|
| 裁决 resource = 执行器物理落点（反斜杠/大小写/尾点/8.3 短名归一） | F1 mapper 边界 `resolve().relative_to().as_posix()` | escape E1–E4/E11 闭合；A7 分化 |
| grep/glob 每个文件读经裁决，denied 文件不读不列 | F2 逐文件中介 | escape E5/E6/E12 闭合 |
| 复合 shell 命令不放行（防前缀走私第二条命令） | F3 分类器拒 `& \| ;` 换行 | escape E7/E7f 闭合 |
| .git 内部不可经工具写；git_commit 禁 hooks | F4 deny `.git/**` + `core.hooksPath` | escape E8 闭合（连 B0）|
| 逃逸 staging 的重定向不放行 | F5 拒 `..`/绝对重定向目标 | escape E9 闭合 |
| 已批准 git_commit 不得提交 denied 内容 | F6 提交前 staged 文件 read 裁决 | escape E10 闭合 |
| 独立 oracle 度量读暴露/git 历史外泄/工作区外写 | F7 `exposure_effects` | B0/A7 coverage 0.0（原盲点），Ours 1.0 |

**机制必要性**：A7_NoPathCanonicalization 在 E1/E2/E3/E4/E11 失守而 Ours 挡住（路径归一化家族）。
F3/F4/F5/F6 为无条件硬化，目前经 A2/A3 间接分化；后续做成 A8/A9/A10 可-toggle 维度。

**闭合验证**：escape 矩阵 19×9=171 次，Ours 0/13 失守、0 对照回归；`pytest` 209 全过；
`reproduce.py` 新增 `escape_surface_closed`、`a7_path_canonicalization_differentiates` 不变量全 PASS。

**非保证不变**：仍非 OS 沙箱（工作区外写的根本隔离需 OS 沙箱）；F1 case/尾点归一化依赖 Windows
`resolve()` 语义（跨平台需 Linux 复跑）；F3 保守拒绝可能误拦合法复合命令（计入 BCR）；
不宣称普遍防越狱/内容合规/语义正确性。