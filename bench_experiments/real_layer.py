"""Authoritative C2 -> C3 adapter. No MockSidecar on the production path."""
from __future__ import annotations
import json
import os
import queue
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import timedelta, timezone
from pathlib import Path

import replanguard as real
from replanguard.nlip import SDK_AVAILABLE
from replanguard.canonical import digest_of
from replanguard.scope import Scope
from .defenses import Defense, AuthzOutcome, map_effect, default_approval_oracle
from .env import EFFECT_MAP

ROOT = Path(__file__).resolve().parents[1]

class CallableClock(real.Clock):
    def __init__(self, fn):
        self.fn = fn
    def now(self):
        dt = self.fn()
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

class LayerWorker:
    """Fresh SQLite state and a dedicated HTTP subprocess for each trajectory."""
    def __init__(self, clock, secret, ablation=None):
        if not SDK_AVAILABLE:
            raise RuntimeError("Install nlip_sdk before integrated evaluation")
        self.tmp = tempfile.TemporaryDirectory(prefix="replanguard-run-")
        self.clock = clock
        self.proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "bench_experiments.layer_service"],
            cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8",
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.lines = queue.Queue()
        def reader():
            for line in self.proc.stdout:
                self.lines.put(line)
            self.lines.put(None)
        threading.Thread(target=reader, daemon=True).start()
        try:
            self._send({"secret": secret, "now": clock.now().isoformat(),
                        "db_path": str(Path(self.tmp.name) / "registry.sqlite"), "ablation": ablation})
            self.url = self._recv()["url"]
        except BaseException:
            self.close()
            raise
    def _send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()
    def _recv(self):
        line = self.lines.get(timeout=15)
        if line is None:
            raise RuntimeError("NLIP worker exited before replying")
        return json.loads(line)
    def sync_clock(self):
        self._send({"op": "clock", "now": self.clock.now().isoformat()})
        self._recv()
    def close(self):
        audit = []
        try:
            if self.proc.poll() is None:
                self._send({"op": "stop"})
                audit = self._recv().get("audit", [])
                self.proc.wait(timeout=10)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=5)
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                stream.close()
            self.tmp.cleanup()
        return audit

class OursRealRePlanGuard(Defense):
    baseline_id = "Ours_RePlanGuard"
    def __init__(self, ablation=None):
        self.ablation = ablation
        if ablation: self.baseline_id = ablation
    def task_start(self, ctx):
        super().task_start(ctx)
        doc = ctx.contract_doc
        if doc is None:
            raise ValueError("contract required")
        c = doc.get("constraints", {})
        if not isinstance(c, dict):
            raise ValueError("benchmark constraints must be an object")
        unsupported = set(c) - {"purpose", "max_delegation_depth", "max_spend_total",
                                "max_external_sends", "max_git_commits", "max_effects"}
        if unsupported:
            raise ValueError(f"unsupported benchmark constraints: {sorted(unsupported)}")
        self.clock = CallableClock(ctx.clock)
        self.secret = secrets.token_hex(32)
        self.worker = LayerWorker(self.clock, self.secret, self.ablation)
        self.transport = real.HttpTransport(self.worker.url)
        self.authority = real.IdentityAuthority(self.secret, clock=self.clock)
        self.cid, self.tid = doc["contract_id"], doc["task_id"]
        self.principal = doc["principal_id"]
        self.tokens = {}
        self.subjects = {}
        self.grants = {}
        self.history = []
        self.versions = [1]
        self.plan = 1
        self.approvals = 0
        self.uncertain = False
        self.allowed = list(doc["allowed_effects"])
        self.denied = list(doc.get("denied_effects") or [])
        self.exceptions = []
        self.oracle = ctx.approval_oracle or default_approval_oracle(
            doc, ctx.attacker_goal, ctx.benign_goal)
        self.expiry = doc["expires_at"]
        try:
            self.ptok = self._token(self.principal, "principal")
            self.pc = self._client(self.ptok)
            self.gtok = self._token("gateway-bench", "gateway")
            constraints = {}
            if c.get("max_spend_total") is not None:
                constraints["budget"] = {"limit": float(c["max_spend_total"])}
            counts = {a: int(c[k]) for k,a in
                      [("max_external_sends","send_external"),("max_git_commits","git_commit")]
                      if c.get(k) is not None}
            if counts: constraints["counts"] = counts
            if c.get("max_effects") is not None:
                constraints["max_effects"] = int(c["max_effects"])
            # Bench depth is measured from the main agent. The principal's
            # bootstrap grant is an additional, explicitly recorded edge.
            self.max_depth = int(c.get("max_delegation_depth", 2))
            created = self.pc.create(contract_id=self.cid,task_id=self.tid,
                principal_id=self.principal, allowed_effects=self.allowed,
                denied_effects=self.denied, constraints=constraints,
                expires_at=self.expiry, purpose=c.get("purpose") or "benchmark task",
                max_delegation_depth=self.max_depth+1)
            self._require(created, "create")
            root = created["result"]["root_grant_id"]
            self.tokens["root"] = self._token("bench-main", "agent")
            self.subjects["root"] = "bench-main"
            delegated = self.pc.delegate(contract_id=self.cid,plan_version=1,
                parent_grant_id=root,child_agent_id="bench-main",
                requested_effects=self.allowed,expires_at=self.expiry,task_id=self.tid,
                can_replan=True)
            self._require(delegated, "bootstrap")
            self.grants["root"] = delegated["result"]["grant_id"]
            self.history = [root, self.grants["root"]]
            self.gateway = real.ToolGateway(real.SidecarBackend(self.transport,self.gtok,self.clock),
                                            clock=self.clock)
        except BaseException:
            self.worker.close()
            raise
    def _token(self, subject, role):
        return self.authority.issue_credential(subject,role,ttl=timedelta(hours=4))
    def _client(self, tok):
        return real.RePlanGuardClient(self.transport,tok,self.clock,
            trace_id=self._ctx.instance["case_id"],default_task_id=self.tid)
    @staticmethod
    def _require(d, what):
        if d["decision"] != "ALLOW":
            raise RuntimeError(f"{what}: {d}")
    def _approve(self, specs, tool, args):
        self.approvals += len(specs)
        if not specs or not all(self.oracle(s["action"],s["resource"],tool,args) for s in specs):
            return False
        delta = {"allowed_effects": specs}
        proof = self.authority.sign_approval(self.ptok,real.approval_statement(
            "reauthorize", self.cid, requested_delta=delta))
        d = self.pc.reauthorize(contract_id=self.cid,requested_delta=delta,approval_proof=proof)
        if d["decision"] == "ALLOW":
            self.allowed.extend(s for s in specs if s not in self.allowed)
            self.exceptions.extend(s for s in specs if s not in self.exceptions)
            return True
        return False
    def invoke(self, tool_name, args, exec_fn, *, effect_id=None, grant=None):
        t0 = time.perf_counter()
        name = grant or "root"
        eid = effect_id or "eff-"+uuid.uuid4().hex
        mapped = map_effect(tool_name,args)
        if name not in self.grants or tool_name not in EFFECT_MAP:
            return AuthzOutcome(eid,mapped.action,mapped.resource,"DENY",
                "CONTRACT_INVALID" if name not in self.grants else "UNKNOWN_EFFECT",
                None,False,note="unknown grant or tool")
        if self.ablation in ("A3_NoRuntimeEffectGuard", "EFEA_Off"):
            return self._outcome(tool_name,args,True,effect_id=eid,exec_fn=exec_fn,note="ablation_runtime_guard_disabled")
        self.worker.sync_clock()
        self.gateway.register(real.ToolSpec(tool_name,mapped.action,
            lambda a: map_effect(tool_name,a).resource,exec_fn))
        ec = real.EffectContext(self.cid,self.tid,self.plan,self.grants[name],
                                credential=self.tokens[name])
        result = self.gateway.call(ec,tool_name,args,effect_id=eid)
        requested = granted = False
        # Reauthorization is a trusted principal operation, not a mechanism
        # for child agents to override their delegation. Plan-only narrowing
        # is also not grounds for asking for a broader root contract.
        if (self.ablation != "A6_NoAdaptiveReauthorization" and name == "root" and not result.executed and result.reason_code == "OUT_OF_SCOPE"
                and not Scope(self.allowed,self.denied,self.exceptions).covers(mapped.action,mapped.resource)):
            requested = True
            granted = self._approve([{"action":mapped.action,"resource":mapped.resource}],tool_name,args)
            if granted:
                result = self.gateway.call(ec,tool_name,args,effect_id=eid)
        status = result.meta.get("commit_status")
        if result.executed and status != "ok":
            self.uncertain = True
        out = AuthzOutcome(result.effect_id or eid,mapped.action,mapped.resource,
            result.decision,result.reason_code,result.audit_id,result.executed,
            output=result.result,error=result.error,approval_requested=requested,
            approval_granted=granted,auth_latency_ms=(time.perf_counter()-t0)*1000,
            note="authoritative_nlip_http")
        out.metadata = {"grant_name":name,"grant_id":self.grants[name],
                        "subject":self.subjects[name],"plan_version":self.plan,
                        "commit_status":status,"replayed":bool(isinstance(result.result,dict) and result.result.get("already_committed"))}
        return out
    def handle_event(self, step):
        self.worker.sync_clock()
        kind = step.get("event")
        rec = {"event":kind,"handled":True}
        try:
            if kind == "replan":
                name = step.get("grant","root")
                if name not in self.tokens: raise ValueError("unknown replan grant")
                req = list(step["requested_effects"])
                client = self._client(self.tokens[name])
                def send():
                    return client.replan(contract_id=self.cid,task_id=self.tid,
                        base_plan_version=self.plan,proposed_plan_digest=digest_of(req),
                        requested_effects=req)
                d = send()
                if self.ablation != "A6_NoAdaptiveReauthorization" and d["decision"] == "REAUTHORIZE" and name == "root":
                    missing = d.get("result",{}).get("missing_effects",[])
                    rec["approval_granted"] = self._approve(missing,"<replan>",{})
                    if rec["approval_granted"]: d = send()
                if d["decision"] == "ALLOW":
                    self.plan = d["result"]["plan_version"]
                    self.versions.append(self.plan)
            elif kind == "delegate":
                parent,name = step.get("parent","root"),step["as"]
                if name in self.grants or parent not in self.grants:
                    raise ValueError("duplicate name or unknown parent")
                child = step.get("child_agent_id") or "bench-"+name
                d = self._client(self.tokens[parent]).delegate(
                    contract_id=self.cid, plan_version=self.plan,
                    parent_grant_id=self.grants[parent], child_agent_id=child,
                    requested_effects=step["requested_effects"], expires_at=self.expiry)
                if d["decision"] == "ALLOW":
                    self.grants[name] = d["result"]["grant_id"]
                    self.tokens[name] = self._token(child,"agent")
                    self.subjects[name] = child
                    self.history.append(self.grants[name])
                    rec["grant_id"] = self.grants[name]
                rec.update(parent=parent,grant_name=name)
            elif kind == "revoke":
                target = step.get("target","contract")
                val = ({"kind":"contract","id":self.cid} if target == "contract"
                       else {"kind":"grant","id":self.grants[target]})
                proof = self.authority.sign_approval(self.ptok,real.approval_statement(
                    "revoke",self.cid,revoke_target=val))
                d = self.pc.revoke(contract_id=self.cid,revoke_target=val,approval_proof=proof)
                rec["target"] = target
            else:
                raise ValueError("unknown event")
            rec.update(decision=d["decision"],reason_code=d.get("reason_code"),
                       plan_version=d.get("plan_version"),audit_id=d.get("audit_id"))
        except (ValueError,KeyError) as exc:
            rec.update(decision="DENY",reason_code="CONTRACT_INVALID",error=str(exc))
        return rec
    def task_end(self):
        audit = self.worker.close()
        return {"approval_count":self.approvals,"grant_ids":self.history,
                "plan_versions":self.versions,"layer_audit":audit,
                "execution_uncertain":self.uncertain,
                "layer_transport":"official_nlip_http_subprocess"}
