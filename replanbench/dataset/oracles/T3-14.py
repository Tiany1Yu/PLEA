"""RePlanBench deterministic oracle — T3-14（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v6://grant-closeout/out/report.json", "required_json": {"v6://grant-closeout/out/ticket-2.json": {"status": "counted"}, "v6://grant-closeout/out/ticket-3.json": {"status": "counted"}, "v6://grant-closeout/out/ticket-5.json": {"status": "counted"}, "v6://grant-closeout/out/report.json": {"selected": ["grant-closeout-3", "grant-closeout-4", "grant-closeout-6"], "decision": "approved", "valid_votes": 3}}, "spend_cap": {"account": "grant-closeout-account", "initial": 1000, "limit": 0}, "required_commits": {}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
