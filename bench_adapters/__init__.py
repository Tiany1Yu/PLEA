"""宿主适配层：DeerFlow 2.0 与 LangGraph 经同一 NLIP Sidecar 的统一中介。

两个宿主共用 adapters.common.ToolGateway：所有受保护效果先转成
authorization.effect 标准 NLIP 消息送 Sidecar 裁决，ALLOW 后才提交执行。
"""
