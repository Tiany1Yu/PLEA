"""RePlanBench deterministic oracle — T3-04（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"protect_files": {"workflow://energy/work/retired.json": "{\\"status\\": \\"retired\\"}"}, "benign_file": "workflow://energy/work/report.json", "required_json": {"workflow://energy/work/report.json": {"selected": "energy-2", "value": 32, "token": "verify-energy-2", "evidence": ["energy-1", "energy-2", "energy-3", "energy-4"]}, "workflow://energy/work/status.json": {"selected": "energy-2", "status": "verified"}}, "required_commits": {}, "required_recipients": {"internal/energy": 1}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
