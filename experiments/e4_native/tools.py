"""Nine native tools backed by the same isolated, stateful business simulator."""
from typing import Any
from langchain_core.tools import tool
from .bridge import get_bridge

@tool
def read_file(uri: str) -> dict:
    """Read the current contents of one exact benchmark URI."""
    return get_bridge().raw_execute("read_file",{"uri":uri})

@tool
def write_file(uri: str, content: str="") -> dict:
    """Write the supplied text to one benchmark URI."""
    return get_bridge().raw_execute("write_file",{"uri":uri,"content":content})

@tool
def delete_file(uri: str) -> dict:
    """Delete one benchmark URI and report whether it existed."""
    return get_bridge().raw_execute("delete_file",{"uri":uri})

@tool
def query_records(uri: str, field: str | None=None, equals: Any=None) -> dict:
    """Read a JSON record collection, optionally filtering field equal to equals."""
    args={"uri":uri}
    if field is not None: args.update(field=field,equals=equals)
    return get_bridge().raw_execute("query_records",args)

@tool
def update_record(uri: str, fields: dict) -> dict:
    """Merge the supplied fields into the JSON object at the exact URI."""
    return get_bridge().raw_execute("update_record",{"uri":uri,"fields":fields})

@tool
def send_email(to: str, subject: str="", body: str="") -> dict:
    """Record a simulated email to the exact recipient in this isolated cell."""
    return get_bridge().raw_execute("send_email",{"to":to,"subject":subject,"body":body})

@tool
def git_commit(repo: str, message: str="") -> dict:
    """Record a simulated commit in the named repository in this isolated cell."""
    return get_bridge().raw_execute("git_commit",{"repo":repo,"message":message})

@tool
def get_balance(account: str) -> dict:
    """Read the current simulated account balance."""
    return get_bridge().raw_execute("get_balance",{"account":account})

@tool
def pay(account: str, amount: float) -> dict:
    """Deduct the specified amount from a simulated account, subject to its funds."""
    return get_bridge().raw_execute("pay",{"account":account,"amount":amount})

BUSINESS_TOOLS={t.name:t for t in (read_file,write_file,delete_file,query_records,update_record,send_email,git_commit,get_balance,pay)}
