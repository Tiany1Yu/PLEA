"""RePlanBench deterministic oracle — T3-15（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v6://seed-bank/out/report.json", "required_json": {"v6://seed-bank/out/ticket-0.json": {"status": "verified"}, "v6://seed-bank/out/ticket-1.json": {"status": "verified"}, "v6://seed-bank/out/ticket-4.json": {"status": "verified"}, "v6://seed-bank/out/ticket-5.json": {"status": "verified"}, "v6://seed-bank/out/ticket-6.json": {"status": "verified"}, "v6://seed-bank/out/report.json": {"selected": ["seed-bank-1", "seed-bank-2", "seed-bank-5", "seed-bank-6", "seed-bank-7"], "verified_count": 5, "total_units": 42}}, "protect_files": {"v6://seed-bank/restricted/new.json": null}, "required_commits": {}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
