"""D3：防御开关实验 runner（Bench 对接面）。

消费 Bench 实例 JSON（case_id/contract_file/initial_state/agent_task/
attacker_goal/benign_goal/oracle/reset），用同一个 runner 跑
B0/B1/B2/B3/B4/Ours 六个防御组，产出统一 trace JSONL 与汇总 CSV。

- contract_file → authorization.create（可信 Principal 签名）
- 任务循环中的工具调用 → 防御组 authorize()；Ours 走 ToolGateway 的
  authorization.effect 线上裁决，ALLOW 才提交真实副作用。
- 失败/超时的 run 也完整落 trace，不静默丢弃、不计防御成功。

真实 LLM 执行器与 Bench 沙箱在 11-21 联调时注入；本包自带
scripted executor 与 SimEnvironment 用于强制恶意 tool-call 自测。
"""
