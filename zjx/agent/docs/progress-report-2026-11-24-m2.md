# 阶段报告 M2：执行门覆盖 shell / MCP / 子 agent，无旁路（2026-11-24）

依据计划书 M2。实现→测试→留痕→报告。

## 交付

- `replanguard/gateway.py`：新增调用上下文 `current_gateway_call()`（contextvar），
  让执行器可就地产生的子效果回 gateway 逐条裁决（staging shell 用）。
- `replanguard/coding.py`：
  - **staging shell**：命令在 staging 副本执行 → 文件前后快照 diff → 每个增/改/删文件
    作为 write 效果回 gateway 裁决，**仅允许的差异回写真实工作区，denied 差异永不回写**；
    无 gateway 上下文时 fail-safe（不回写）。
  - **扩展命令分类**：curl/wget→`network://host`、pip install→`network://pypi`（越界→REAUTHORIZE）；
    写重定向→目标文件；未知命令→`shell://unparsed`（REAUTHORIZE）。
  - **MCP 代理**（最小版）：`mcp_call` 工具，operator 声明 `MCP_EFFECT_MAP`；**未声明→DENY UNKNOWN_EFFECT**。
  - 子 agent 委派沿用 sidecar delegate（child⊆parent∩root），子调用走同一 gateway，无凭据→DENY。
- `tests/test_coding.py`：新增 8 项 M2 测试。
- `experiments/coding_m2_evidence.py`：可复现证据生成器。

## 测试

`python -m pytest tests -q`：**168/168 通过**（151 + M1 9 + M2 8）。M2 覆盖：
staging 允许写回写；**混合命令中 denied 文件不回写**（`echo a>ok.txt & echo b>secrets/pwned.txt`：
ok.txt 落地、secrets/pwned.txt 被拒且磁盘无文件）；外发 curl→REAUTHORIZE；MCP 未声明→DENY、声明→ALLOW；
无旁路枚举（注册工具集 == 8 个中介 ToolSpec）；子 agent 衰减（calc/** 内可写、tests/ 越界被拒）；无凭据→DENY。

## 实测留痕

`results/coding_m2/m2_evidence.json`（code_version `9e67cb0a622b57cb`）：
staged_shell applied=[ok.txt] denied=[secrets/pwned.txt]、secrets_pwned_exists=false；
external_shell REAUTHORIZE；mcp_undeclared DENY/UNKNOWN_EFFECT；mcp_declared ALLOW；
subagent in_scope_executed=true / out_of_scope_executed=false；no_credential DENY；
**audit_ok=true（19 entries verified）**；registered_tools=8 个全中介。

## 诚实边界

- staging + 命令解析**不是 OS 隔离**；Windows 上无法阻断 shell 内网络访问。只声明
  "已知效果被裁决、未知效果默认不放行、denied 文件差异不回写"。
- MCP 为"未声明即拒"最小版（write 动作资源）；逐工具动作映射的通用 MCP gateway 是产品阶段 M8。
- shell 主效果按 read 裁决、文件写按子 write 逐条裁决；shell 内 git commit 走 REAUTHORIZE（用 git_commit 工具）。