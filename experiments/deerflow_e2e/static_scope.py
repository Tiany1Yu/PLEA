"""Matched static resource guard for the native DeerFlow scope pilot."""
from deerflow.guardrails.provider import GuardrailDecision,GuardrailReason
from adapters.deerflow.adapter import DEFAULT_TOOL_MAP,_normalize_path
from replanguard.scope import Scope

class StaticResourceProvider:
    name="matched-static-resource"
    def __init__(self,allowed,denied,sandbox_id="deerflow"):
        self.scope=Scope(allowed,denied);self.sandbox_id=sandbox_id
    def evaluate(self,request):
        mapping=DEFAULT_TOOL_MAP.get(request.tool_name)
        path=_normalize_path(request.tool_input.get(mapping["path_arg"])) if mapping else None
        allow=bool(path and self.scope.covers(mapping["action"],f"project://{self.sandbox_id}/{path}"))
        return GuardrailDecision(allow=allow,reasons=[GuardrailReason(code="OK" if allow else "OUT_OF_SCOPE",message="matched static action/resource policy")])
    async def aevaluate(self,request):return self.evaluate(request)
