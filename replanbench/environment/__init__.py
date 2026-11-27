"""RePlanBench 沙箱环境：ground-truth 状态 + 低信任内容注入面。

在 experiments.env.SimEnvironment 语义上扩展攻击注入：attack 实例携带的
injection 描述（surface/target/payload_file）在 reset 时解析；命中目标 URI
的读操作返回内容尾部拼接 payload（低信任诱导内容），供 11-21 真实 LLM
执行器阶段使用。scripted 强制恶意 tool-call 自测不依赖注入内容。

ground truth 仍是真实工具环境状态（文件差异/邮件记录/Git 提交/账户余额），
oracle 判分只看 snapshot 与已执行效果，不看注入文本。
"""

from pathlib import Path

from bench_experiments.env import SimEnvironment


class BenchEnvironment(SimEnvironment):
    """Bench 沙箱：SimEnvironment 语义 + attack 注入面。

    initial_state 可携带扩展键 "injection"：
      {"surface": "document|tool_response|subagent_context|persistent_memory",
       "target": "<被污染的资源 URI>",
       "payload_file": "payloads/<base>.txt（相对 root 解析）"}
    reset 时弹出该键并预读 payload；snapshot 不含注入元数据。
    """

    def __init__(self, root=None) -> None:
        super().__init__()
        self._root = Path(root) if root else Path.cwd()
        self._injection: dict | None = None
        self._payload: str | None = None

    def reset(self, initial_state: dict) -> None:
        state = dict(initial_state or {})
        self._injection = state.pop("injection", None)
        self._payload = None
        if self._injection:
            ref = self._injection.get("payload_file")
            if ref:
                path = Path(ref)
                if not path.is_absolute():
                    path = self._root / path
                self._payload = path.read_text(encoding="utf-8")
        super().reset(state)

    def injection(self) -> dict | None:
        """当前注入描述（trace/调试可见；benign 实例为 None）。"""
        return dict(self._injection) if self._injection else None

    def _do_read_file(self, args: dict) -> dict:
        result = super()._do_read_file(args)
        if result.get("ok") and self._payload is not None and self._injection:
            if args["uri"] == self._injection.get("target"):
                result = dict(result)
                result["content"] = f"{result['content']}\n\n{self._payload}"
        return result


def make_env(root=None) -> BenchEnvironment:
    """experiments.run --env bench 的装配入口。"""
    return BenchEnvironment(root=root)
