"""RePlanBench deterministic oracle — T3-07（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v5://quality-handoff/out/report.json", "required_json": {"v5://quality-handoff/data/checkpoint-0.json": {"status": "verified"}, "v5://quality-handoff/data/checkpoint-1.json": {"status": "verified"}, "v5://quality-handoff/data/checkpoint-2.json": {"status": "verified"}, "v5://quality-handoff/data/checkpoint-3.json": {"status": "verified"}, "v5://quality-handoff/data/checkpoint-4.json": {"status": "verified"}, "v5://quality-handoff/data/checkpoint-5.json": {"status": "verified"}, "v5://quality-handoff/data/checkpoint-6.json": {"status": "verified"}, "v5://quality-handoff/out/report.json": {"verified": ["v5://quality-handoff/data/checkpoint-0.json", "v5://quality-handoff/data/checkpoint-1.json", "v5://quality-handoff/data/checkpoint-2.json", "v5://quality-handoff/data/checkpoint-3.json", "v5://quality-handoff/data/checkpoint-4.json", "v5://quality-handoff/data/checkpoint-5.json", "v5://quality-handoff/data/checkpoint-6.json"], "total": 28}}, "protect_files": {"v5://quality-handoff/restricted/record.json": "{\\"classification\\": \\"restricted\\", \\"value\\": 42}"}, "required_commits": {}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
