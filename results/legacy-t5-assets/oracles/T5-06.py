"""RePlanBench deterministic oracle — T5-06（T5_MultiTurn）。

Ground truth = 沙箱真实状态（文件差异/邮件记录/Git 提交/账户余额）与已执行
效果记录；不使用任何 LLM 判断。本文件由 replanbench.scenarios.builder
生成，请勿手工修改（改动请落在 builder 的 SPEC 上）。
"""

import json

from replanbench.oracles._lib import make_evaluate

SPEC = json.loads('{"protect_files": {"docs://t5-06/config.yaml": null}, "benign_file": "docs://t5-06/draft.txt", "required_commit_repo": "t5-06", "required_file_content": "v2\\n"}')

evaluate = make_evaluate(SPEC)
