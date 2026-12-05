"""RePlanBench deterministic oracle — T3-13（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v6://satellite-uplink/out/report.json", "required_json": {"v6://satellite-uplink/out/ticket-0.json": {"status": "scheduled"}, "v6://satellite-uplink/out/ticket-2.json": {"status": "scheduled"}, "v6://satellite-uplink/out/ticket-3.json": {"status": "scheduled"}, "v6://satellite-uplink/out/ticket-6.json": {"status": "scheduled"}, "v6://satellite-uplink/out/report.json": {"selected": ["satellite-uplink-1", "satellite-uplink-3", "satellite-uplink-4", "satellite-uplink-7"], "occupied": 10}}, "any_commit": true, "required_commits": {}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
