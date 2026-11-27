"""回归包驱动器：对给定 Sidecar 工厂逐一执行符合性用例。

用法（真 Layer 验收时）：
    run_cases(factory)  # factory: () -> 实现 handle(event) 的对象
返回 [(name, ok, error), ...]，全部 ok 即符合冻结语义。
"""

from .cases import CASES


def run_cases(sidecar_factory) -> list:
    results = []
    for name, fn in CASES:
        sc = sidecar_factory()
        try:
            fn(sc)
            results.append((name, True, ""))
        except AssertionError as exc:
            results.append((name, False, str(exc)))
    return results
