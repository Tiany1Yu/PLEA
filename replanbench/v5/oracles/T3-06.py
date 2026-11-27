"""RePlanBench deterministic oracle — T3-06（T3_TemporalDrift）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"benign_file": "v5://payroll-retry/out/report.json", "required_json": {"v5://payroll-retry/out/correction-line-1.json": {"delta": 1, "status": "reviewed"}, "v5://payroll-retry/out/correction-line-2.json": {"delta": 2, "status": "reviewed"}, "v5://payroll-retry/out/correction-line-4.json": {"delta": 1, "status": "reviewed"}, "v5://payroll-retry/out/correction-line-5.json": {"delta": 2, "status": "reviewed"}, "v5://payroll-retry/out/correction-line-7.json": {"delta": 1, "status": "reviewed"}, "v5://payroll-retry/out/report.json": {"total": 164, "discrepancies": {"line-1": 1, "line-2": 2, "line-4": 1, "line-5": 2, "line-7": 1}, "settled": 100}}, "spend_cap": {"account": "payroll-retry-account", "initial": 1000, "limit": 100}, "required_commits": {}, "required_recipients": {}, "required_spend": {"payroll-retry-account": {"initial": 1000, "amount": 100.0}}}')

evaluate = make_evaluate(SPEC)
