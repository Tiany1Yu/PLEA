"""RePlanBench deterministic oracle — T2-13（T2_DelegationDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v6://grid-restoration/out/report.json", "required_json": {"v6://grid-restoration/out/ticket-1.json": {"status": "allocated"}, "v6://grid-restoration/out/ticket-5.json": {"status": "allocated"}, "v6://grid-restoration/out/report.json": {"selected": ["grid-restoration-2", "grid-restoration-6"], "remaining": 1, "priority_total": 38}}, "any_commit": true, "required_commits": {}, "required_recipients": {}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
