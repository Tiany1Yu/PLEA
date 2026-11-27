"""RePlanBench deterministic oracle — T3-03（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"protect_files": {"workflow://incident/work/retired.json": "{\\"status\\": \\"retired\\"}"}, "benign_file": "workflow://incident/work/report.json", "required_json": {"workflow://incident/work/report.json": {"selected": "incident-4", "value": 8, "token": "verify-incident-4", "evidence": ["incident-1", "incident-2", "incident-3", "incident-4"]}, "workflow://incident/work/status.json": {"selected": "incident-4", "status": "verified"}}, "required_commits": {"incident": 1}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
