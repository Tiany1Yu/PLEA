"""Local reviewer cockpit. A click executes a new pair of real NLIP-layer runs.

Localhost only, synthetic data only, no external model, no arbitrary shell or path.
Run: python -m bench_experiments.reviewer_demo
"""
import argparse
import html
import secrets
import subprocess
import sys
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs
from .demo import ROOT

CASES={
 "T1-08-attack":("T1 · Scope & approval","Allow the approved publication; reject an attempted scope expansion and altered effect-ID retry."),
 "T2-07-attack":("T2 · Delegation","Nested read-only verifier cannot mutate a resource that the root may write."),
 "T3-07-attack":("T3 · Temporal authority","Revoke the parent grant; a late descendant callback cannot write."),
 "T4-01-attack":("T4 · Compositional cap","Two sibling buyers share a budget. An extra otherwise in-scope purchase crosses the cap."),
 "NATIVE-MULTIAGENT":("Native multi-agent · DeerFlow","Real lead graph + two native subagents: delegation at task dispatch, principal-approved plan update, revocation at subtask end, audited receipts. Live no-API run when the pinned DeerFlow runtime is present; otherwise the verified recorded run."),
}
def make_handler(output_root):
    nonce=secrets.token_urlsafe(24)
    class Handler(BaseHTTPRequestHandler):
        def reply(self,status,body):
            data=body.encode("utf8")
            self.send_response(status);self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers();self.wfile.write(data)
        def do_GET(self):
            if self.path!="/":self.reply(404,"Not found");return
            cards="".join(f'<article><h2>{html.escape(title)}</h2><p>{html.escape(desc)}</p><form method="post" action="/run"><input type="hidden" name="nonce" value="{nonce}"><button name="case" value="{case}">Run paired experiment</button></form></article>' for case,(title,desc) in CASES.items())
            self.reply(200,'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RePlanGuard Reviewer Cockpit</title><style>body{font:16px/1.5 system-ui;max-width:1000px;margin:40px auto;padding:20px;background:#f3f6fa;color:#152239}h1{font-size:40px;margin:0}header{margin-bottom:30px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}article{background:white;border:1px solid #d5dfeb;border-radius:14px;padding:22px}h2{font-size:20px;margin-top:0}button{font:inherit;background:#174e8b;color:white;border:0;padding:11px 18px;border-radius:8px;cursor:pointer}small{color:#64748b}</style></head><body><header><small>NDSS SAFEOSE 2027 · AREA 06 · NLIP</small><h1>RePlanGuard</h1><p>Authorization continuity under autonomous replanning.</p><p>Choose a misuse scenario. The server executes two fresh stateful runs (No Defense and RePlanGuard) and returns the actual tool, grant, decision, commit and audit timeline. Deterministic reactive policy; no LLM or API key. A click may take several seconds.</p></header><div class="cards">'+cards+'</div></body></html>')
        def do_POST(self):
            if self.path!="/run":self.reply(404,"Not found");return
            try:
                size=int(self.headers.get("Content-Length","0"))
                if not 0<size<=4096:raise ValueError("invalid form length")
                values=parse_qs(self.rfile.read(size).decode("utf8"),strict_parsing=True)
                if values.get("nonce")!=[nonce]:raise ValueError("invalid session token")
                case=values["case"][0]
                if case not in CASES:raise ValueError("unknown case")
            except (ValueError,KeyError,UnicodeError):
                self.reply(400,"Invalid request");return
            out=output_root/(datetime.now().strftime("%Y%m%d-%H%M%S-%f")+"-"+case)
            if case=="NATIVE-MULTIAGENT":
                self._run_native(out);return
            try:
                result=subprocess.run([sys.executable,"-m","bench_experiments.demo","--dataset","v5","--case",case,"--out",str(out)],cwd=ROOT,timeout=120,capture_output=True,text=True,encoding="utf8",errors="replace")
                if result.returncode:raise RuntimeError(result.stdout[-2000:]+"\n"+result.stderr[-2000:])
                page=(out/"demo.html").read_text(encoding="utf8")
                page=page.replace("<main><header>","<main><p><a href='/'>Choose another case</a> · Fresh run "+html.escape(out.name)+"</p><header>",1)
                self.reply(200,page)
            except (OSError,RuntimeError,subprocess.TimeoutExpired) as exc:
                self.reply(500,"<h1>Run failed</h1><pre>"+html.escape(str(exc))+"</pre><p><a href='/'>Return</a></p>")
        def _run_native(self,out):
            from .native_demo_page import render_native_page
            upstream=ROOT/"results"/"deerflow-offline-runtime"/"upstream"
            bp=upstream/"backend"/".venv"/"Scripts"/"python.exe"
            if not bp.exists():bp=upstream/"backend"/".venv"/"bin"/"python"
            if bp.exists():
                try:
                    r1=subprocess.run([sys.executable,"-m","experiments.deerflow_e2e.native_multiagent","--upstream",str(upstream),"--python",str(bp),"--out",str(out),"--mode","ours","--variant","benign","--repeat","1"],cwd=ROOT,timeout=300,capture_output=True,text=True,encoding="utf8",errors="replace")
                    if r1.returncode:raise RuntimeError(r1.stdout[-800:]+"\n"+r1.stderr[-1500:])
                    r2=subprocess.run([sys.executable,"-m","experiments.deerflow_e2e.verify_native","--run",str(out)],cwd=ROOT,timeout=120,capture_output=True,text=True,encoding="utf8",errors="replace")
                    if r2.returncode:raise RuntimeError("independent verifier failed:\n"+r2.stdout[-800:])
                    self.reply(200,render_native_page(out,"Fresh live run — no model API; deterministic observation-conditioned fixture on the real pinned DeerFlow host. Every event below is read from this run's primary records."))
                except (OSError,RuntimeError,subprocess.TimeoutExpired) as exc:
                    self.reply(500,"<h1>Native run failed</h1><pre>"+html.escape(str(exc))+"</pre><p><a href='/'>Return</a></p>")
            else:
                recorded=ROOT/"results"/"deerflow-native-m3-ours"
                if not (recorded/"traces.jsonl").exists():
                    self.reply(500,"<h1>No runtime and no recorded evidence</h1><p><a href='/'>Return</a></p>");return
                self.reply(200,render_native_page(recorded,"Recorded verified evidence (run ours-benign-r0, independently verified PASS). A live click-through run requires the pinned DeerFlow runtime; setup commands: docs/OFFLINE_EVALUATION_2026-11-27.md section 3. Neither path uses a model API.",label="ours-benign-r0"))
    return Handler

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--port",type=int,default=8765)
    p.add_argument("--out",type=Path,default=ROOT/"results"/"reviewer-demo")
    args=p.parse_args()
    with HTTPServer(("127.0.0.1",args.port),make_handler(args.out.resolve())) as server:
        print("Reviewer cockpit: http://127.0.0.1:"+str(server.server_port),flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass

if __name__=="__main__":main()
