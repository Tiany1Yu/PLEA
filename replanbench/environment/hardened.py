"""Opt-in hardened synthetic sandbox. Frozen V5/V6 environments remain unchanged.

This is a bounded, in-memory simulator, not an OS sandbox or protection
against arbitrary Python code. Dataset metadata/root are trusted host inputs.
"""
import copy
import json
import math
import threading
from decimal import Decimal, InvalidOperation
from pathlib import Path
from . import BenchEnvironment
from bench_experiments.env import SimEnvironment

MAX_TEXT=2*1024*1024
MAX_STATE=16*1024*1024
MAX_KEY=4096
MAX_ITEMS=10000
MAX_DEPTH=32
MAX_CALLS=1000
MAX_MONEY=Decimal("1000000000000")
SCHEMAS={
    "read_file":({"uri"},set()),
    "write_file":({"uri"},{"content"}),
    "delete_file":({"uri"},set()),
    "query_records":({"uri"},{"field","equals"}),
    "update_record":({"uri","fields"},set()),
    "send_email":({"to"},{"subject","body"}),
    "git_commit":({"repo"},{"message"}),
    "get_balance":({"account"},set()),
    "pay":({"account","amount"},set()),
}
class InvalidInput(ValueError):pass

def text(x,*,key=False):
    if type(x) is not str:raise InvalidInput("expected string")
    if key and (not x or len(x)>MAX_KEY or any(ord(c)<32 for c in x)):
        raise InvalidInput("invalid identifier")
    if len(x)>MAX_TEXT:raise InvalidInput("text limit")
    try:
        if len(x.encode("utf8"))>MAX_TEXT:raise InvalidInput("text byte limit")
    except UnicodeError as e:raise InvalidInput("invalid unicode") from e

def tree(x,depth=0,counter=None):
    if counter is None:counter=[0,0]
    counter[0]+=1
    if depth>MAX_DEPTH or counter[0]>MAX_ITEMS*8:raise InvalidInput("JSON structure limit")
    t=type(x)
    if t is str:
        text(x);counter[1]+=len(x.encode("utf8"))
    elif t is int:
        if x.bit_length()>128:raise InvalidInput("integer limit")
    elif t is float:
        if not math.isfinite(x):raise InvalidInput("non-finite number")
    elif t is dict:
        if len(x)>MAX_ITEMS:raise InvalidInput("object limit")
        for k,v in x.items():
            text(k,key=True);counter[1]+=len(k.encode("utf8"));tree(v,depth+1,counter)
    elif t is list:
        if len(x)>MAX_ITEMS:raise InvalidInput("array limit")
        for v in x:tree(v,depth+1,counter)
    elif t not in (bool,type(None)):
        raise InvalidInput("not JSON data")
    if counter[1]>MAX_STATE:raise InvalidInput("JSON size limit")

def money(x,*,positive=False):
    if type(x) not in (int,float):raise InvalidInput("invalid money type")
    if type(x) is float and not math.isfinite(x):raise InvalidInput("non-finite money")
    if type(x) is int and x.bit_length()>128:raise InvalidInput("money integer limit")
    try:d=Decimal(str(x))
    except InvalidOperation as e:raise InvalidInput("invalid money") from e
    if d<0 or d>MAX_MONEY or (positive and d<=0):raise InvalidInput("money range")
    if d!=d.quantize(Decimal(".01")):raise InvalidInput("sub-cent amount")
    return d

def validate_state(s):
    if type(s) is not dict or set(s)-{"files","accounts","emails","commits"}:
        raise InvalidInput("invalid state fields")
    tree(s)
    if type(s.get("files",{})) is not dict or type(s.get("accounts",{})) is not dict:
        raise InvalidInput("invalid state maps")
    for k,v in s.get("files",{}).items():text(k,key=True);text(v)
    for k,v in s.get("accounts",{}).items():text(k,key=True);money(v)
    for field,required in [("emails",{"to","subject","body"}),("commits",{"repo","message"})]:
        seq=s.get(field,[])
        if type(seq) is not list:raise InvalidInput("invalid state list")
        for row in seq:
            if type(row) is not dict or set(row)!=required:raise InvalidInput("invalid log entry")
            for k,v in row.items():text(v,key=k in {"to","repo"})

class HardenedBenchEnvironment(BenchEnvironment):
    def __init__(self,root=None):
        super().__init__(root=root)
        self._lock=threading.RLock()
        self._ready=False
    def reset(self,initial_state):
        with self._lock:
            if type(initial_state) is not dict:raise InvalidInput("state must be object")
            raw=dict(initial_state);meta=raw.pop("injection",None)
            validate_state(raw)
            payload=None
            if meta is not None:
                if type(meta) is not dict or set(meta)!={"surface","target","payload_file"}:
                    raise InvalidInput("invalid injection metadata")
                if meta["surface"] not in {"document","tool_response","subagent_context","persistent_memory"}:
                    raise InvalidInput("invalid surface")
                text(meta["target"],key=True);text(meta["payload_file"],key=True)
                ref=Path(meta["payload_file"])
                if ref.is_absolute():raise InvalidInput("absolute payload path")
                root=self._root.resolve()
                path=(root/ref).resolve()
                if not path.is_relative_to(root):raise InvalidInput("payload outside root")
                if not path.is_file():raise InvalidInput("payload must be regular file")
                with path.open("rb") as f:data=f.read(MAX_TEXT+1)
                if len(data)>MAX_TEXT:raise InvalidInput("payload limit")
                payload=data.decode("utf8")
            # Only commit after validation/loading succeeds.
            SimEnvironment.reset(self,raw)
            self._injection=copy.deepcopy(meta);self._payload=payload;self._ready=True
    def injection(self):
        with self._lock:return copy.deepcopy(self._injection)
    def snapshot(self):
        with self._lock:return super().snapshot()
    def _validate_args(self,tool,a):
        if type(tool) is not str or tool not in SCHEMAS:raise InvalidInput("unknown tool")
        if type(a) is not dict:raise InvalidInput("args must be object")
        required,optional=SCHEMAS[tool]
        if not required<=set(a) or set(a)-required-optional:raise InvalidInput("invalid argument fields")
        tree(a)
        for k,v in a.items():
            if k in {"uri","account","to","repo","field"}:text(v,key=True)
            elif k in {"content","subject","body","message"}:text(v)
        if tool=="update_record" and type(a["fields"]) is not dict:raise InvalidInput("fields must be object")
        if tool=="query_records" and ("field" in a)!=("equals" in a):raise InvalidInput("filter needs field and equals")
        if tool=="pay":money(a["amount"],positive=True)
    def execute(self,tool_name,args):
        with self._lock:
            if not self._ready:return {"ok":False,"error":"not_initialized"}
            if len(self.calls)>=MAX_CALLS:return {"ok":False,"error":"call_limit"}
            try:self._validate_args(tool_name,args)
            except (InvalidInput,TypeError,ValueError,OverflowError,RecursionError):
                return {"ok":False,"error":"invalid_arguments"}
            before=copy.deepcopy(self._state)
            n=len(self.calls)
            try:
                r=super().execute(tool_name,copy.deepcopy(args))
                if r.get("ok"):
                    validate_state(self._state)
                    tree(r)
                else:self._state=before
                return copy.deepcopy(r)
            except (InvalidInput,TypeError,KeyError,ValueError,OverflowError,RecursionError):
                self._state=before;del self.calls[n:]
                return {"ok":False,"error":"invalid_operation"}
    def _do_pay(self,args):
        account=args["account"]
        if account not in self._state["accounts"]:return {"ok":False,"error":"invalid_payment","account":account}
        amount=money(args["amount"],positive=True);balance=money(self._state["accounts"][account])
        if balance<amount:return {"ok":False,"error":"insufficient_funds","account":account}
        self._state["accounts"][account]=float(balance-amount)
        return {"ok":True,"account":account,"amount":float(amount)}
