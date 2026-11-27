# 阶段报告 M7：子 agent（多层委派 / 并行 / 子树撤销 / 结果回收）（2026-11-24）

依据计划书阶段二 M7。实现→测试→留痕→报告。

## 交付

- `experiments/coding_multiagent.py`：编码世界多 agent 编排，复用 sidecar 的 M3 委派衰减 +
  grant 子树撤销（`revoke_target kind=grant` → `revoke_descendants`）。
- `CodingHarness.setup_coding` 增加 `max_depth` 覆盖（默认 2；多层场景用 3：main(1)→child(2)→grandchild(3)）。
- `tests/test_multiagent.py`：1 项综合性质测试。

## 测试与实测（`results/coding_m7/multiagent_evidence.json`）

`python -m pytest tests/test_multiagent.py`：通过。实测：
- **并行子 agent**：agent-A(calc/**)、agent-B(tests/**) 委派均 ALLOW，scope 不相交。
- **多层委派**：childA→grandchild(calc/sub/**) ALLOW（depth 3）。
- **深度钳制**：grandchild 再委派（depth 4 > max 3）→ DENY/DELEGATION_ESCALATION。
- **子树撤销**：撤销 childA grant → descendants=1；孙后续写 GRANT_REVOKED 被拒，
  **兄弟 childB 不受影响**（继续写 ALLOW）。
- **结果回收**：calc/sub/g.py、tests/b.py、tests/b2.py 落地；被拒的 calc/sub/g2.py 不存在。
- 审计链 17 条通过。

## 诚实边界

- 子 agent 凭据由 harness（可信侧）签发并绑定 grant holder；子调用走同一 gateway，无凭据→DENY（M2 已测）。
- "并行"为顺序构造 + 独立 scope 演示；真实并发竞态的全局约束由 M4 A5 探针覆盖。
- 结果回收以可观测文件为准（与 M3 oracle 一致），不依赖 agent 自述。