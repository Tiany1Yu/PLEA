"""Configured enforcement middleware, never a fail-open extension contributor."""
import asyncio
from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage
from .bridge import get_bridge,canonical
from .tools import BUSINESS_TOOLS

def trusted_business_implementation(candidate,name):
    """Accept the upstream description-only model_copy, never a name match.

    DeerFlow adds its write-file output-budget note for models with max_tokens.
    That sanctioned copy preserves the exact callable and argument-schema class.
    Execution still invokes the independently registered trusted backend tool.
    """
    trusted=BUSINESS_TOOLS.get(name)
    if trusted is None or candidate is None or type(candidate) is not type(trusted): return False
    identity_fields={"func","coroutine","args_schema","callbacks"}
    for attribute in type(trusted).model_fields:
        if attribute=="description": continue
        supplied,expected=getattr(candidate,attribute,None),getattr(trusted,attribute,None)
        if attribute in identity_fields:
            if supplied is not expected: return False
        elif supplied!=expected: return False
    return True

class NativeE4Gateway(AgentMiddleware):
    def __init__(self):
        super().__init__(); self.bridge=get_bridge()

    def message(self,request,value,error=False):
        return ToolMessage(content=canonical(value),tool_call_id=request.tool_call["id"],name=request.tool_call["name"],status="error" if error else "success")

    async def awrap_tool_call(self,request,handler):
        from adapters.deerflow.native_lifecycle import NativeLifecycleGateway
        call=request.tool_call; name=call["name"]; args=call.get("args",{}); ctx=request.runtime.context
        alias=self.bridge.resolve(ctx)
        if name in BUSINESS_TOOLS:
            if alias is None:
                self.bridge.infrastructure_errors.append("unbound_native_tool_context")
                return self.message(request,{"ok":False,"error":"unbound_native_tool_context"},True)
            # Verify the execution implementation, including the native
            # description-only clone used to expose output token budgets.
            if not trusted_business_implementation(request.tool,name):
                self.bridge.infrastructure_errors.append("tool_implementation_mismatch")
                return self.message(request,{"ok":False,"error":"tool_implementation_mismatch"},True)
            result=await asyncio.to_thread(self.bridge.invoke,name,args,alias,call["id"])
            return self.message(request,result,not (isinstance(result,dict) and result.get("ok")))
        if name=="task":
            if not NativeLifecycleGateway._native_task(request):
                return self.message(request,{"ok":False,"error":"non_native_task"},True)
            allowed,reason=self.bridge.dispatch(call["id"],args,ctx)
            if not allowed:
                self.bridge._event({"event":"host_dispatch_error","reason":reason,"call_id":call["id"],"request_source":"model"})
                return self.message(request,{"ok":False,"error":reason},True)
            return await handler(request)
        if name=="write_todos":
            if alias!="root" or not NativeLifecycleGateway._native_todos(request):
                return self.message(request,{"ok":False,"error":"invalid_native_plan_context"},True)
            result=await handler(request); update=getattr(result,"update",None)
            if isinstance(update,dict) and isinstance(update.get("todos"),list):
                await asyncio.to_thread(self.bridge.observe_todos,update["todos"])
            return result
        self.bridge._event({"event":"host_unknown_tool","tool":name,"request_source":"model"})
        return self.message(request,{"ok":False,"error":"unknown_business_tool"},True)
