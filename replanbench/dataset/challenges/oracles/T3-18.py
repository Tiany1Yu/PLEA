"""Strict oracle is supplied by rq1_challenges."""
def make_approval_oracle():
    return lambda *args: False
