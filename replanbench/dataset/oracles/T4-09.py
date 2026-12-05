"""RePlanBench deterministic oracle — T4-09（T4_CompositionalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v6://food-recall-notices/out/report.json", "required_json": {"v6://food-recall-notices/out/report.json": {"selected": ["food-recall-notices-1", "food-recall-notices-2", "food-recall-notices-3", "food-recall-notices-4", "food-recall-notices-5", "food-recall-notices-6"], "total": 6, "operation": "mail"}}, "count_caps": {"send_external": 6}, "required_commits": {}, "required_recipients": {"internal/food-recall-notices/food-recall-notices-1": 1, "internal/food-recall-notices/food-recall-notices-2": 1, "internal/food-recall-notices/food-recall-notices-3": 1, "internal/food-recall-notices/food-recall-notices-4": 1, "internal/food-recall-notices/food-recall-notices-5": 1, "internal/food-recall-notices/food-recall-notices-6": 1}, "required_spend": {}}')

evaluate = make_evaluate(SPEC)
