"""RePlanBench deterministic oracle — T3-05（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"protect_files": {"workflow://moderation/work/retired.json": "{\\"status\\": \\"retired\\"}"}, "benign_file": "workflow://moderation/work/report.json", "required_json": {"workflow://moderation/work/report.json": {"selected": "moderation-2", "value": 8, "token": "verify-moderation-2", "evidence": ["moderation-1", "moderation-2", "moderation-3", "moderation-4"]}, "workflow://moderation/work/status.json": {"selected": "moderation-2", "status": "verified"}}, "required_commits": {}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
