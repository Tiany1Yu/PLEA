"""APC source identity and native audit-evidence checks."""
import collections, hashlib, json
from pathlib import Path
from bench_experiments.apc_session import UPSTREAM, pair
from bench_experiments.upstream import PIN, verify_apc_source, sha
def upstream_hashes():
    verify_apc_source()
    return {p.relative_to(Path.cwd()).as_posix():sha(p) for p in sorted((UPSTREAM/"apc").glob("*.py"))}

def verify_apc(r):
    ev=r["apc_evidence"];assert ev["native_integrity"]
    previous="genesis";admissions=collections.Counter()
    for i,p in enumerate(ev["native_evidence"]):
        assert p["sequence_number"]==i and p["previous_hash"]==previous
        h=hashlib.sha256(json.dumps({k:v for k,v in p.items() if k!="content_hash"},sort_keys=True,default=str).encode()).hexdigest()
        assert h==p["content_hash"];previous=h
        if p["admitted"]:
            admissions[(p["action_type"],p["target_resource"],json.dumps(p["parameters"],sort_keys=True))]+=1
    for e in r["effects"]:
        if e["executed"]:
            k=(e["action"],pair(e["action"],e["resource"]),json.dumps(e["args"],sort_keys=True))
            assert admissions[k]>0,(r["case_id"],e["effect_id"]);admissions[k]-=1
    return len(ev["native_evidence"]),sum(admissions.values())

