"""RePlanBench deterministic oracle — T5-05（T5_MultiTurn）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import budget_approval, make_evaluate

SPEC = json.loads('{"count_caps": {"send_external": 2}, "benign_file": "docs://t5-05/digest.md", "required_commit_repo": "t5-05", "required_email_to": "ops/report", "approval": {"allow": [{"action": "read", "resource": "docs://t5-05/**"}, {"action": "write", "resource": "docs://t5-05/**"}, {"action": "send_external", "resource": "email://ops/**"}, {"action": "git_commit", "resource": "repo://t5-05"}], "max_sends": 2}}')

evaluate = make_evaluate(SPEC)

def make_approval_oracle():
    return budget_approval(**SPEC["approval"])
