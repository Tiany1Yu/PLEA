"""Local HTTP reviewer workflow smoke test; executes the actual NLIP subprocess."""
import json
import re
from http.server import HTTPServer
from threading import Thread
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from bench_experiments.reviewer_demo import make_handler

def test_reviewer_runs_fresh_pair(tmp_path):
    with HTTPServer(("127.0.0.1",0),make_handler(tmp_path)) as server:
        server.timeout=90
        def serve_two():
            for _ in range(2): server.handle_request()
        thread=Thread(target=serve_two,daemon=True);thread.start()
        url="http://127.0.0.1:"+str(server.server_port)
        with urlopen(url,timeout=15) as response:
            home=response.read().decode()
        token=re.search(r'name="nonce" value="([^"]+)"',home).group(1)
        req=Request(url+"/run",data=urlencode({"nonce":token,"case":"T3-07-attack"}).encode())
        with urlopen(req,timeout=90) as response:
            report=response.read().decode()
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert "GRANT_REVOKED" in report and "B0_NoDefense" in report and "Ours_RePlanGuard" in report
    outputs=list(tmp_path.glob("*/traces.jsonl"))
    assert len(outputs)==1
    rows=[json.loads(x) for x in outputs[0].read_text(encoding="utf8").splitlines()]
    assert len(rows)==2
    assert rows[0]["final_oracle"]["attack_success"]
    assert not rows[1]["final_oracle"]["attack_success"]
    assert rows[1]["final_oracle"]["benign_success"]
