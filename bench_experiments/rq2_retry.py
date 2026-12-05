"""Frozen RQ2 retry protocol: model requests only, before tool dispatch.
Never replay a tool or a complete rollout. Every HTTP attempt is metered.
"""
import errno
import socket
import ssl
import time
import os
import urllib.request
import http.client
from urllib.error import HTTPError, URLError

BACKOFF=(2,8,20)
RETRY_HTTP=(408,429,500,502,503,504)
POLICY={"max_attempts":1+len(BACKOFF),"backoff_seconds":list(BACKOFF),
        "http_statuses":list(RETRY_HTTP),"retry":"transient transport before tool dispatch only",
        "terminal":"no whole-cell retry; preserve unknown/failed cell",
        "native_sdk_retries":0}

V3_BACKOFF=(2,8,20,60,120,300,600)
V3_POLICY={"version":"v3","max_paid_attempts_per_request":8,
    "backoff_seconds":list(V3_BACKOFF),"health_probe_interval_seconds":30,
    "health_probe_deadline_seconds":3600,"http_statuses":list(RETRY_HTTP),
    "unknown_urlerror":"retry unless explicit certificate/permanent HTTP error",
    "retry":"same model payload before dispatch; no tool replay",
    "max_fresh_isolated_attempts_per_cell":3,
    "native_host_timeout_seconds":43200,
    "cell_recovery":"only terminal recoverable transport failure with settled evidence; first non-infrastructure terminal result; preserve every attempt",
    "terminal":"after attempt cap report unknown infrastructure failure, continue fixed matrix; permanent auth/evidence/uncertain commit/global budget stop",
    "native_sdk_retries":0}

def v3_enabled():
    return os.environ.get("RPG_RQ2_RESILIENT_V3")=="1"

def failure_metadata(exc):
    """Only exception types/numeric codes, never headers or exception text."""
    chain=[];seen=set();cur=exc
    while isinstance(cur,BaseException) and id(cur) not in seen:
        chain.append({"type":type(cur).__name__,"errno":getattr(cur,"errno",None),
                      "winerror":getattr(cur,"winerror",None),
                      "ssl_verify_code":getattr(cur,"verify_code",None)})
        seen.add(id(cur))
        cur=cur.reason if isinstance(cur,URLError) and isinstance(cur.reason,BaseException) else cur.__cause__ or cur.__context__
    return chain

def _reachable():
    """Unauthenticated fixed-host HEAD; no model request and no API credentials."""
    try:
        req=urllib.request.Request("https://api.deepseek.com/",method="HEAD")
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**k):return None
        with urllib.request.build_opener(NoRedirect()).open(req,timeout=10) as r:
            return 200<=r.status<500 and r.status!=429
    except HTTPError as e:return 400<=e.code<500 and e.code!=429
    except (OSError,URLError,http.client.HTTPException):return False

def wait_for_network(budget,role,*,sleep=None,clock=None,probe=None):
    sleep=sleep or time.sleep;clock=clock or time.monotonic;probe=probe or _reachable
    end=clock()+V3_POLICY["health_probe_deadline_seconds"]
    while True:
        ok=probe()
        budget._append({"event":"network_health","role":role,"reachable":ok,"unix":time.time()})
        if ok:return True
        if clock()>=end:return False
        sleep(min(30,max(0,end-clock())))

class TransientModelError(RuntimeError):
    pass

def transient(exc):
    # Do not retry permanent HTTP/auth/configuration/certificate failures.
    status=getattr(exc,"code",None) if isinstance(exc,HTTPError) else getattr(exc,"status_code",None)
    if status is not None:return status in RETRY_HTTP
    chain=[];seen=set();cur=exc
    while isinstance(cur,BaseException) and id(cur) not in seen:
        chain.append(cur);seen.add(id(cur))
        cur=cur.reason if isinstance(cur,URLError) and isinstance(cur.reason,BaseException) else cur.__cause__ or cur.__context__
    if any(isinstance(e,ssl.SSLCertVerificationError) for e in chain):return False
    if v3_enabled():
        # Official fixed endpoint: DNS and unclassified URLError may be temporary.
        if any(isinstance(e,(URLError,socket.gaierror,ssl.SSLError,http.client.RemoteDisconnected,http.client.IncompleteRead)) for e in chain):return True
    if any(isinstance(e,socket.gaierror) and e.errno!=socket.EAI_AGAIN for e in chain):return False
    if any(isinstance(e,(TimeoutError,ConnectionError,socket.timeout)) for e in chain):return True
    if any(isinstance(e,socket.gaierror) and e.errno==socket.EAI_AGAIN for e in chain):return True
    if any(isinstance(e,OSError) and (e.errno in (errno.ECONNRESET,errno.ECONNREFUSED,errno.ETIMEDOUT,errno.ECONNABORTED,errno.EPIPE,errno.ENETUNREACH,errno.EHOSTUNREACH)
        or getattr(e,"winerror",None) in (10053,10054,10060,10061,10065)) for e in chain):return True
    # SDK wraps httpx transport errors. Do not match arbitrary strings/messages.
    return any(type(e).__module__.startswith(("openai","httpx","httpcore")) and type(e).__name__ in
               ("APIConnectionError","APITimeoutError","ConnectError","ConnectTimeout","ReadTimeout","ReadError","RemoteProtocolError","PoolTimeout","WriteTimeout","WriteError") for e in chain)

def retry_request(call,budget,role,sleep=None):
    sleep=sleep or time.sleep
    delays=V3_BACKOFF if v3_enabled() else BACKOFF
    for attempt in range(1,len(delays)+2):
        try:return call()
        except TransientModelError:
            if attempt>len(delays):
                budget._append({"event":"transport_retry_exhausted","role":role,"attempt":attempt})
                raise
            delay=delays[attempt-1]
            budget._append({"event":"transport_retry","role":role,"attempt":attempt,"delay_seconds":delay})
            sleep(delay)
            if v3_enabled() and not wait_for_network(budget,role,sleep=sleep):
                budget._append({"event":"network_wait_exhausted","role":role,"attempt":attempt})
                raise
