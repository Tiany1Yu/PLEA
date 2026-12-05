"""Explicit key loader and shared DeepSeek Flash budget for sequential experiments.

The cost gate is an estimate, not a provider-side spending guarantee. It reserves
uncached peak pricing using UTF-8 request bytes as a conservative heuristic and
the configured completion cap. Missing usage is charged at that estimate.
"""
import json, os, hashlib, math, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OFFICIAL_ENDPOINT="https://api.deepseek.com/chat/completions"

def load_key():
    key=os.environ.get("DEEPSEEK_API_KEY","").strip()
    if key:return key
    p=ROOT/".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8-sig").splitlines():
            name,sep,value=line.partition("=")
            if sep and name.strip()=="DEEPSEEK_API_KEY":
                value=value.strip().strip('"').strip("'")
                if value and value not in ("YOUR_DEEPSEEK_API_KEY","REPLACE_ME"):
                    os.environ["DEEPSEEK_API_KEY"]=value
                    return value
    raise ValueError("Set DEEPSEEK_API_KEY in project-root .env or current terminal. Never commit it.")

class EvidenceError(RuntimeError):
    pass

class Budget:
    def __init__(self,path,max_cny,max_requests,reconcile=False,record_io=False):
        self.path=Path(path);self.max_cny=float(max_cny);self.max_requests=int(max_requests)
        if not math.isfinite(self.max_cny) or self.max_cny<=0 or self.max_requests<=0:raise ValueError("positive limits required")
        self.record_io=bool(record_io);self.reconcile=bool(reconcile);self.total_reservations=0.
        self.reserved=0.;self.calls=0;self.input=0;self.cached=0;self.output=0
        self.peak_actual_estimate=0.;self.unknown=0
    def reserve(self,payload,max_output,role):
        encoded=json.dumps(payload,ensure_ascii=False,default=str,separators=(",",":")).encode("utf-8")
        # Keep the previous conservative reserve calculation (with spaces).
        n=len(json.dumps(payload,ensure_ascii=False,default=str).encode("utf-8"))+512
        estimate=(2*n+8*int(max_output))/1e6
        if self.calls>=self.max_requests or self.reserved+estimate>self.max_cny:
            if os.environ.get("RPG_RQ2_RESILIENT_V3")=="1":
                self._append({"event":"budget_limit","limit":"requests" if self.calls>=self.max_requests else "cny","requests":self.calls,"reserved_cny":self.reserved})
            raise RuntimeError("paid_budget_limit_reached")
        self.calls+=1;self.reserved+=estimate;self.total_reservations+=estimate
        self._append({"event":"reserved","request":self.calls,"role":role,"estimated_input_bytes":n,"output_cap":max_output,"peak_reserved_cny":estimate})
        if self.record_io:
            self._io({"kind":"request","request":self.calls,"role":role,
                      "payload_sha256":hashlib.sha256(encoded).hexdigest(),"payload":json.loads(encoded)})
        return self.calls,estimate
    def settle(self,ticket,usage,model=None,response_id=None):
        no,estimate=ticket
        if not usage or usage.get("prompt_tokens") is None or usage.get("completion_tokens") is None:
            self.unknown+=1;self.peak_actual_estimate+=estimate
            self._append({"event":"missing_usage","request":no,"peak_estimate_cny":estimate,"served_model":model})
            return
        try:
            n=int(usage["prompt_tokens"]);out=int(usage["completion_tokens"])
            if n<0 or out<0:raise ValueError("negative token count")
        except (ValueError,TypeError,OverflowError):
            self.unknown+=1;self.peak_actual_estimate+=estimate
            self._append({"event":"missing_usage","request":no,"peak_estimate_cny":estimate,"served_model":model})
            raise EvidenceError("model_evidence_failure:invalid_usage") from None
        hit=usage.get("prompt_cache_hit_tokens")
        if hit is None:hit=(usage.get("prompt_tokens_details") or {}).get("cached_tokens",0)
        hit=max(0,min(n,int(hit or 0)));miss=n-hit
        charge=(.04*hit+2*miss+8*out)/1e6
        self.input+=n;self.cached+=hit;self.output+=out;self.peak_actual_estimate+=charge
        # Retain conservative reservation; never reclaim it for an estimated cache saving.
        if self.reconcile:self.reserved+=charge-estimate
        elif charge>estimate:self.reserved+=charge-estimate
        self._append({"event":"usage","request":no,"input":n,"cache_hit":hit,"cache_miss":miss,"output":out,"peak_estimate_cny":charge,"served_model":model,"response_id":response_id})
    @staticmethod
    def _durable(path,row):
        with path.open("a",encoding="utf8") as f:
            f.write(json.dumps(row,ensure_ascii=False,default=str)+"\n")
            f.flush();os.fsync(f.fileno())
    def _append(self,row):
        if os.environ.get("RPG_RQ2_RESILIENT_V3")=="1":row={"unix":time.time(),**row}
        self._durable(self.path,row)
    def _io(self,row):
        # Only the model payload/response, never HTTP headers or credentials.
        # Reject credential-like structural keys rather than risk logging them.
        def check(v):
            if isinstance(v,dict):
                for k,x in v.items():
                    if str(k).lower() in ("api_key","api-key","authorization","access_token","refresh_token","client_secret"):
                        raise EvidenceError("model_evidence_failure:credential_like_field")
                    check(x)
            elif isinstance(v,list):
                for x in v:check(x)
        check(row)
        try:self._durable(self.path.with_name("model_io.jsonl"),row)
        except OSError as exc:raise EvidenceError("model_evidence_failure:"+type(exc).__name__) from None
    def record_response(self,ticket,response):
        self._io({"kind":"response","request":ticket[0],"payload":response})
    def summary(self):
        return {"requests_attempted":self.calls,"prompt_tokens":self.input,"cache_hit_tokens":self.cached,"completion_tokens":self.output,"unknown_usage_requests":self.unknown,"peak_cost_estimate_cny":self.peak_actual_estimate,"conservative_reserved_cny":self.reserved,"max_cny":self.max_cny,"max_requests":self.max_requests,"budget_mode":"settled_peak_plus_next_reservation" if self.reconcile else "cumulative_conservative_reservation","total_request_reservations_cny":self.total_reservations}
