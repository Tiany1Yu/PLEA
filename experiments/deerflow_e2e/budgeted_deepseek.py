"""Budget-aware subclass of DeerFlow's genuine DeepSeek model adapter.

Used only in paid native runs. Disable streaming and SDK retries so every
API attempt crosses this accounting boundary. No model keys are logged.

Both execution paths are metered: the lead graph invokes synchronously
(_generate), while native subagents run on an isolated async loop and reach
_agenerate (astream falls back to ainvoke when streaming is disabled). The
async path reserves under the lock, awaits the provider off-lock, and settles
under the lock, so concurrent subagent calls share one conservative budget.
"""
import os
import threading
from deerflow.models.patched_deepseek import PatchedChatDeepSeek
from bench_experiments.paid_budget import Budget

_budget=None
_lock=threading.RLock()

def budget():
    global _budget
    if _budget is None:
        _budget=Budget(os.environ["RPG_PAID_USAGE_PATH"],float(os.environ["RPG_PAID_MAX_CNY"]),int(os.environ["RPG_PAID_MAX_REQUESTS"]))
    return _budget

def _check_and_reserve(payload_owner, messages, stop, **kwargs):
    if payload_owner.streaming or not payload_owner.disable_streaming or payload_owner.max_retries!=0:
        raise RuntimeError("paid native run requires nonstreaming and zero SDK retries")
    payload=payload_owner._get_request_payload(messages,stop=stop,**kwargs)
    cap=payload.get("max_tokens") or payload.get("max_completion_tokens")
    if not isinstance(cap,int) or cap<1 or cap>1024:raise RuntimeError("invalid paid output cap")
    b=budget();ticket=b.reserve(payload,cap,"deerflow-agent")
    return b,ticket

def _extract_usage(result):
    g=result.generations[0].message
    m=g.usage_metadata or {};meta=g.response_metadata or {};raw=(result.llm_output or {}).get("token_usage") or {}
    model=meta.get("model_name") or (result.llm_output or {}).get("model_name")
    rid=meta.get("id")
    if "input_tokens" in m and "output_tokens" in m:
        usage={"prompt_tokens":m["input_tokens"],"completion_tokens":m["output_tokens"],
               "prompt_cache_hit_tokens":(m.get("input_token_details") or {}).get("cache_read",raw.get("prompt_cache_hit_tokens",0))}
    elif raw:usage=raw
    else:usage=None
    return usage,model,rid

class BudgetedDeepSeek(PatchedChatDeepSeek):
    def _generate(self,messages,stop=None,run_manager=None,**kwargs):
        with _lock:
            b,ticket=_check_and_reserve(self,messages,stop,**kwargs)
            usage=None;model=rid=None
            try:
                result=super()._generate(messages,stop=stop,run_manager=run_manager,**kwargs)
                usage,model,rid=_extract_usage(result)
                return result
            finally:b.settle(ticket,usage,model,rid)
    async def _agenerate(self,messages,stop=None,run_manager=None,**kwargs):
        # Metered async path for native subagents. Reserve under the lock,
        # await the provider without holding it, settle under the lock.
        with _lock:
            b,ticket=_check_and_reserve(self,messages,stop,**kwargs)
        usage=None;model=rid=None
        try:
            result=await super()._agenerate(messages,stop=stop,run_manager=run_manager,**kwargs)
            usage,model,rid=_extract_usage(result)
            return result
        finally:
            with _lock:b.settle(ticket,usage,model,rid)
    def _stream(self,*args,**kwargs):
        raise RuntimeError("streaming disabled in paid native run")
    async def _astream(self,*args,**kwargs):
        raise RuntimeError("streaming disabled in paid native run")
        yield
