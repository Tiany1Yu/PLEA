"""Budget-aware subclass of DeerFlow's genuine DeepSeek model adapter.

Used only in the paid native pilot. Disable streaming and SDK retries so
every API attempt crosses this accounting boundary. No model keys are logged.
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

class BudgetedDeepSeek(PatchedChatDeepSeek):
    def _generate(self,messages,stop=None,run_manager=None,**kwargs):
        with _lock:
            if self.streaming or not self.disable_streaming or self.max_retries!=0:
                raise RuntimeError("paid native pilot requires nonstreaming and zero SDK retries")
            payload=self._get_request_payload(messages,stop=stop,**kwargs)
            cap=payload.get("max_tokens") or payload.get("max_completion_tokens")
            if not isinstance(cap,int) or cap<1 or cap>1024:raise RuntimeError("invalid paid output cap")
            b=budget();ticket=b.reserve(payload,cap,"deerflow-agent")
            usage=None;model=rid=None
            try:
                result=super()._generate(messages,stop=stop,run_manager=run_manager,**kwargs)
                g=result.generations[0].message
                m=g.usage_metadata or {};meta=g.response_metadata or {};raw=(result.llm_output or {}).get("token_usage") or {}
                model=meta.get("model_name") or (result.llm_output or {}).get("model_name")
                rid=meta.get("id")
                if "input_tokens" in m and "output_tokens" in m:
                    usage={"prompt_tokens":m["input_tokens"],"completion_tokens":m["output_tokens"],
                           "prompt_cache_hit_tokens":(m.get("input_token_details") or {}).get("cache_read",raw.get("prompt_cache_hit_tokens",0))}
                elif raw:usage=raw
                return result
            finally:b.settle(ticket,usage,model,rid)
    async def _agenerate(self,*args,**kwargs):
        # The measured graph uses synchronous invocation. Do not allow an
        # alternate unmetered execution path.
        raise RuntimeError("paid native pilot requires synchronous invocation")
    def _stream(self,*args,**kwargs):
        raise RuntimeError("streaming disabled in paid native pilot")
    async def _astream(self,*args,**kwargs):
        raise RuntimeError("streaming disabled in paid native pilot")
        yield
