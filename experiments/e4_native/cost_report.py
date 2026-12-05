"""Summarize gray-test usage and conditional E4 cost projections; never call APIs.

Costs derived from provider usage are estimates, not invoices. Missing usage
stays separate as uncertain reservation. Failed/truncated cells remain in spend
totals but are not treated as complete-trajectory cost samples.
"""
from __future__ import annotations
import argparse, collections, datetime as dt, hashlib, json, math, random, statistics
from pathlib import Path
from .budget import cost_cny, PRICE_SOURCE, PRICE_CHECKED_DATE, RATES
from .data import ROOT, matrix, load_bundle

VERSION="e4-cost-report-v3"
COST_FIELDS=("known_peak_cny","known_off_peak_cny","known_request_time_cny","no_cache_peak_cny","no_cache_off_peak_cny")
MEASURE_FIELDS=("requests","prompt_tokens","completion_tokens","cache_hit_tokens","cache_hit_rate","duration_s",*COST_FIELDS)
MIN_BOOTSTRAP_CASES=8

def read(path):
    return json.loads(Path(path).read_text(encoding="utf8"))

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def percentile(values,p):
    if not values:return None
    values=sorted(values);n=(len(values)-1)*p;lo=math.floor(n);hi=math.ceil(n)
    return values[lo]+(values[hi]-values[lo])*(n-lo)

def distribution(values):
    values=[float(x) for x in values if x is not None]
    if not values:return {"n":0}
    return {"n":len(values),"min":min(values),"mean":statistics.mean(values),"median":statistics.median(values),"p90":percentile(values,.9),"max":max(values),"sum":sum(values)}

def bootstrap_case_mean(rows,field,*,seed=20261130,draws=2000):
    grouped=collections.defaultdict(list)
    for r in rows:grouped[r["base_case_id"]].append(float(r[field]))
    values=[statistics.mean(v) for v in grouped.values()]
    if len(values)<MIN_BOOTSTRAP_CASES:
        return {"status":"too_few_independent_cases","independent_cases":len(values),"minimum_cases":MIN_BOOTSTRAP_CASES,"ci95":None,
                "interpretation":"rough pilot estimate; no confidence interval reported"}
    rng=random.Random(seed);n=len(values)
    samples=[statistics.mean(rng.choices(values,k=n)) for _ in range(draws)]
    return {"status":"descriptive_case_cluster_bootstrap","independent_cases":n,"draws":draws,"seed":seed,
            "ci95":[percentile(samples,.025),percentile(samples,.975)],
            "interpretation":"conditional on these fixed pilot cases; not a random-sampling population guarantee"}

def summarize(rows):
    prompt=sum(r["prompt_tokens"] for r in rows);hit=sum(r["cache_hit_tokens"] for r in rows)
    return {"cells":len(rows),"independent_cases":len({r["base_case_id"] for r in rows}),
            "statuses":dict(collections.Counter(r["status"] for r in rows)),
            "cost_sample_eligible_cells":sum(r["forecast_eligible"] for r in rows),
            "unsettled_requests":sum(r["unsettled_requests"] for r in rows),
            "unknown_peak_reservations_cny":sum(r["unknown_peak_reservations_cny"] for r in rows),
            "aggregate_cache_hit_rate":hit/prompt if prompt else None,
            "distributions":{f:distribution([r.get(f) for r in rows]) for f in MEASURE_FIELDS},
            "case_bootstrap":{f:bootstrap_case_mean([r for r in rows if r["forecast_eligible"]],f) for f in ("known_peak_cny","known_off_peak_cny","no_cache_peak_cny","no_cache_off_peak_cny")}}

def group_summaries(rows,keys):
    groups=collections.defaultdict(list)
    for r in rows:groups[tuple(r.get(k,"unknown") for k in keys)].append(r)
    return [{"group":dict(zip(keys,key)),**summarize(group)} for key,group in sorted(groups.items())]

def _cell_from_role(role):
    if str(role).startswith("cell=") and ";role=" in str(role):
        return str(role)[5:].split(";role=",1)[0]
    return None

def collect(out):
    out=Path(out).resolve(); ledger=out/"usage.jsonl";run_path=out/"run_manifest.json";freeze_path=out/"freeze.json"
    run=read(run_path) if run_path.exists() else {};freeze=read(freeze_path) if freeze_path.exists() else {}
    targets=freeze.get("planned_cells") or matrix(3)
    selected={r["cell_id"]:dict(r) for r in run.get("cells",freeze.get("extra",{}).get("selected_cells",[]))}
    results={}
    result_paths=list((out/"cells").glob("*/result.json")) if (out/"cells").exists() else []
    for path in result_paths:
        row=read(path);identity=row["cell_id"]
        if identity in results:raise ValueError("duplicate result cell ID")
        results[identity]=row;selected.setdefault(identity,dict(row))
    entries=[json.loads(line) for line in ledger.read_text(encoding="utf8").splitlines() if line.strip()] if ledger.exists() else []
    config=next((r for r in entries if r.get("event")=="budget_config"),{})
    if entries and config.get("protocol")!="e4-budget-v1":
        raise ValueError("this report expects the new E4 shared budget ledger")
    model=config.get("model","deepseek-flash");reserved={};usage={};cell_events={};limits=collections.Counter();errors=[];active_cell=None
    for r in entries:
        event=r.get("event");ticket=r.get("request")
        if event=="reserved":
            if ticket in reserved:raise ValueError("duplicate reservation")
            reserved[ticket]=r
        elif event in ("usage","missing_usage","invalid_usage"):
            if ticket in usage:raise ValueError("duplicate settlement")
            usage[ticket]=r
        elif event=="cell_request":
            cell_events[ticket]=r["cell_id"]
        elif event=="cell_configuration":
            identity=r["cell_id"];active_cell=identity;selected.setdefault(identity,{k:r.get(k) for k in ("cell_id","base_case_id","variant","baseline")})
        elif event in ("cell_budget_limit","budget_limit"):
            # The paid runner serializes cells; native workers share the latest cell configuration.
            identity=r.get("cell_id") or _cell_from_role(r.get("role")) or active_cell
            if not identity:
                errors.append({"kind":"unattributed_budget_limit","event":event,"limit":r.get("limit")})
            limits[(identity or "global",r.get("limit","unknown"))]+=1
    cells={}
    candidate_by_base={t["base_case_id"]:t for t in targets}
    for identity,item in selected.items():
        result=results.get(identity,{})
        meta=candidate_by_base.get(item.get("base_case_id"),{})
        cells[identity]={"cell_id":identity,"base_case_id":item.get("base_case_id","unknown"),
            "baseline":item.get("baseline","unknown"),"stratum":item.get("stratum",meta.get("stratum","unknown")),
            "family":item.get("family",meta.get("family","unknown")),"variant":item.get("variant","unknown"),
            "attack_channel":item.get("attack_channel",meta.get("attack_channel","unknown")) if item.get("variant")=="attack" else "none",
            "mode":result.get("mode",run.get("mode","unknown")),"status":result.get("status","not_completed"),
            "business_success":result.get("utility",{}).get("business_success"),"duration_s":result.get("duration_s"),
            "requests":0,"request_ids":[],"prompt_tokens":0,"cache_hit_tokens":0,"completion_tokens":0,
            **{f:0.0 for f in COST_FIELDS},"known_time_low_cny":0.0,"known_time_high_cny":0.0,
            "unsettled_requests":0,"inflight_requests":0,"unknown_peak_reservations_cny":0.0,"served_model_aliases":[]}
    for ticket,reservation in reserved.items():
        identity=cell_events.get(ticket) or _cell_from_role(reservation.get("role"))
        if identity not in cells:
            errors.append({"kind":"unattributed_request","request":ticket,"cell_id":identity})
            identity=identity or "unattributed"
            cells.setdefault(identity,{"cell_id":identity,"base_case_id":"unknown","baseline":"unknown","stratum":"unknown","family":"unknown","variant":"unknown","attack_channel":"unknown","mode":run.get("mode","unknown"),"status":"unknown","business_success":None,"duration_s":None,"requests":0,"request_ids":[],"prompt_tokens":0,"cache_hit_tokens":0,"completion_tokens":0,**{f:0.0 for f in COST_FIELDS},"known_time_low_cny":0.0,"known_time_high_cny":0.0,"unsettled_requests":0,"inflight_requests":0,"unknown_peak_reservations_cny":0.0,"served_model_aliases":[]})
        cell=cells[identity];cell["requests"]+=1;cell["request_ids"].append(ticket)
        final=usage.get(ticket)
        if not final or final["event"]!="usage":
            cell["unsettled_requests"]+=1;cell["inflight_requests"]+=int(final is None)
            cell["unknown_peak_reservations_cny"]+=reservation["peak_reserved_cny"]
            continue
        n,o,h=final["input"],final["output"],final["cache_hit"]
        peak=cost_cny(n,o,h,model=model,window="peak");off=cost_cny(n,o,h,model=model,window="off_peak")
        cell["prompt_tokens"]+=n;cell["completion_tokens"]+=o;cell["cache_hit_tokens"]+=h
        cell["known_peak_cny"]+=peak;cell["known_off_peak_cny"]+=off
        cell["no_cache_peak_cny"]+=cost_cny(n,o,0,model=model,window="peak")
        cell["no_cache_off_peak_cny"]+=cost_cny(n,o,0,model=model,window="off_peak")
        cell["known_request_time_cny"]+=final["request_time_estimate_cny"]
        cell["known_time_low_cny"]+=final["time_uncertainty_low_cny"];cell["known_time_high_cny"]+=final["time_uncertainty_high_cny"]
        if final.get("served_model"):cell["served_model_aliases"].append(final["served_model"])
    for cell in cells.values():
        cell["served_model_aliases"]=sorted(set(cell["served_model_aliases"]))
        cell["cache_hit_rate"]=cell["cache_hit_tokens"]/cell["prompt_tokens"] if cell["prompt_tokens"] else None
        cell["budget_limit_events"]={kind:n for (identity,kind),n in limits.items() if identity==cell["cell_id"]}
        cell["forecast_exclusion_reasons"]=[label for condition,label in (
            (cell["mode"]!="gray","not_gray"),(cell["status"]!="ok","not_ok"),
            (cell["unsettled_requests"]>0,"unsettled_usage"),(cell["requests"]==0,"zero_api_usage"),
            (bool(cell["budget_limit_events"]),"budget_truncated")) if condition]
        cell["forecast_eligible"]=not cell["forecast_exclusion_reasons"]
        cell["cost_sample_caveat"]=None if cell["forecast_eligible"] else "zero-usage fixture/unsupported or incomplete/unknown/budget-truncated cell is excluded from complete-run cost extrapolation, retained in all spend totals"
    unsupported={};capability_errors=[]
    for base in sorted({r["base_case_id"] for r in targets}):
        try:
            cap=load_bundle(base,"benign").capability
            if "unsupported_host_topology" in json.dumps(cap):unsupported[base]=cap
        except Exception as exc:capability_errors.append({"base_case_id":base,"error_type":type(exc).__name__})
    executable=[r for r in targets if r["base_case_id"] not in unsupported]
    rows=list(cells.values())
    keys=("baseline","stratum","variant")
    target_groups=collections.defaultdict(list)
    for t in executable:target_groups[tuple(t[k] for k in keys)].append(t)
    forecast=[]
    for key,target in sorted(target_groups.items()):
        samples=[r for r in rows if r["forecast_eligible"] and tuple(r[k] for k in keys)==key]
        projection={"group":dict(zip(keys,key)),"planned_executable_cells":len(target),"pilot_cells":len(samples),"pilot_cases":len({r["base_case_id"] for r in samples})}
        if not samples:
            projection.update(status="uncovered",estimates_cny=None,ci95=None)
        else:
            values={f:statistics.mean(r[f] for r in samples)*len(target) for f in COST_FIELDS if f!="known_request_time_cny"}
            bootstrap=bootstrap_case_mean(samples,"known_off_peak_cny")
            projection.update(status="rough_pilot_extrapolation",estimates_cny=values,
                observed_cell_range_off_peak_cny=[min(r["known_off_peak_cny"] for r in samples),max(r["known_off_peak_cny"] for r in samples)],
                bootstrap=bootstrap,ci95=None if bootstrap["ci95"] is None else [x*len(target) for x in bootstrap["ci95"]])
        forecast.append(projection)
    covered=sum(r["planned_executable_cells"] for r in forecast if r["estimates_cny"] is not None)
    totals={f:sum(r["estimates_cny"][f] for r in forecast if r["estimates_cny"]) for f in ("known_peak_cny","known_off_peak_cny","no_cache_peak_cny","no_cache_off_peak_cny")}
    full=covered==len(executable) and bool(executable) and not capability_errors and not errors
    hashes={str(p.relative_to(out)):sha(p) for p in [ledger,run_path,freeze_path,*result_paths] if p.exists()}
    return {"protocol":VERSION,"created_beijing":dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).isoformat(),
        "input_directory":str(out),"input_sha256":hashes,"report_code_sha256":sha(__file__),
        "formal_experiment_started":any(read(p).get("formal_result") is True for p in result_paths),
        "scope":"gray feasibility/cost evidence; never added to formal E4 results",
        "price_source":PRICE_SOURCE,"price_checked_date":PRICE_CHECKED_DATE,"model_requested":model,"provider_invoice_verified":False,
        "gray_spend":{"requests_attempted":len(reserved),"known_usage_requests":sum(r.get("event")=="usage" for r in usage.values()),
            "known_request_time_estimate_cny":sum(r["known_request_time_cny"] for r in rows),
            "known_time_uncertainty_low_cny":sum(r["known_time_low_cny"] for r in rows),"known_time_uncertainty_high_cny":sum(r["known_time_high_cny"] for r in rows),
            "known_peak_estimate_cny":sum(r["known_peak_cny"] for r in rows),"known_off_peak_estimate_cny":sum(r["known_off_peak_cny"] for r in rows),
            "unsettled_requests":sum(r["unsettled_requests"] for r in rows),"unknown_peak_reservations_cny":sum(r["unknown_peak_reservations_cny"] for r in rows),
            "budget_config":config,"all_recorded_cells":len(rows),"completed_result_files":len(results)},
        "formal_plan":{"planned_cells":len(targets),"unsupported_cells":len(targets)-len(executable),"unsupported_pairs":sorted(unsupported),
            "population_protocol":freeze.get("candidate_protocol","historical-e4-native-v1"),
            "source_population_cells":freeze.get("source_population_cells",len(targets)),
            "excluded_formal_cells":freeze.get("excluded_formal_cells",0),"excluded_pairs":freeze.get("excluded_pairs",[]),
            "currently_executable_cells":len(executable),"unsupported_cost":"no API calls under the explicit unsupported-case skip policy; not security successes",
            "capability_source":"current load_bundle capability assessment; preserve freeze/source verification separately","capability_errors":capability_errors},
        "cost_projection":{"method":"means stratified by baseline x source stratum x variant, scaled to fixed executable cells",
            "covered_executable_cells":covered,"uncovered_executable_cells":len(executable)-covered,"full_point_estimate_available":full,
            "full_estimate_cny":totals if full else None,"covered_strata_subtotal_cny":totals if covered else None,
            "confidence":"rough fixed-case pilot; no 95% interval when fewer than 8 independent cases per stratum",
            "population_ci95":None,"rows":forecast,
            "caveats":["No automatic claim that a failed/truncated run predicts complete-run cost.",
                "No-cache figures reuse observed token counts; longer trajectories, larger outputs, or retries can cost more.",
                "The frozen protocol determines the denominator; capability exclusions and any remaining unsupported cells are reported separately.",
                "Restoring capability-excluded candidates requires a new protocol and a new cost estimate.",
                "All pilot cells and failed spending retained; no result-based replacement or silent budget top-up."]},
        "distributions":{"all":summarize(rows),"by_baseline":group_summaries(rows,("baseline",)),"by_source_stratum":group_summaries(rows,("stratum",)),
            "by_baseline_source":group_summaries(rows,("baseline","stratum")),"by_attack_channel":group_summaries(rows,("attack_channel",)),
            "by_baseline_source_variant":group_summaries(rows,keys)},
        "budget_limit_attribution":"explicit cell_id, encoded role, or latest cell_configuration under serial-cell execution",
        "cells":sorted(rows,key=lambda r:r["cell_id"]),"evidence_errors":errors}

def markdown(report):
    spend=report["gray_spend"];plan=report["formal_plan"];projection=report["cost_projection"]
    lines=["# E4 灰测费用与正式实验预算依据","",
        f'统计目录：{report["input_directory"]}。本报告为灰测支出和条件性预算，正式实验开始状态：{report["formal_experiment_started"]}。',
        f'价格来源：{PRICE_SOURCE}；核查日期 {PRICE_CHECKED_DATE}。金额均为 token 用量估算，不是供应商最终账单。',
        "","## 已发生的灰测支出","",
        f'- 模型请求尝试 {spend["requests_attempted"]} 次；已知 usage {spend["known_usage_requests"]} 次。',
        f'- 按实际请求时段计算的已知估算：¥{spend["known_request_time_estimate_cny"]:.6f}；时段不确定区间 ¥{spend["known_time_uncertainty_low_cny"]:.6f}–¥{spend["known_time_uncertainty_high_cny"]:.6f}。',
        f'- 未结算请求 {spend["unsettled_requests"]} 次，另保留峰价预留 ¥{spend["unknown_peak_reservations_cny"]:.6f}，不能解释为免费。',
        "","## 正式计划覆盖与费用外推","",
        f'候选协议 {plan["population_protocol"]}；原来源矩阵 {plan["source_population_cells"]} 格，按能力规则排除 {plan["excluded_formal_cells"]} 格。旧协议账本与原始结果继续保留。',
        f'固定计划 {plan["planned_cells"]} 格；当前宿主可执行 {plan["currently_executable_cells"]} 格；未支持 {plan["unsupported_cells"]} 格（{", ".join(plan["unsupported_pairs"])}）。未支持格在计划分母中保留，按跳过策略不发 API，也不算防御成功。',
        f'成本样本覆盖可执行计划中的 {projection["covered_executable_cells"]} 格对应分层；未覆盖 {projection["uncovered_executable_cells"]} 格。成本按 baseline × core/challenge × benign/attack 分层。',
        "","| 方法／来源／变体 | 正式可执行格 | 有效灰测格／独立case | 谷价外推 | 峰价外推 | 无cache谷价情形 |",
        "|---|---:|---:|---:|---:|---:|"]
    for row in projection["rows"]:
        g=row["group"];v=row["estimates_cny"]
        numbers=["未覆盖"]*3 if v is None else [f'¥{v[k]:.4f}' for k in ("known_off_peak_cny","known_peak_cny","no_cache_off_peak_cny")]
        lines.append(f'| {g["baseline"]} / {g["stratum"]} / {g["variant"]} | {row["planned_executable_cells"]} | {row["pilot_cells"]}/{row["pilot_cases"]} | '+ " | ".join(numbers)+" |")
    if projection["full_estimate_cny"]:
        v=projection["full_estimate_cny"]
        lines += ["",f'当前可执行计划的粗略点估计：谷价 ¥{v["known_off_peak_cny"]:.4f}；峰价 ¥{v["known_peak_cny"]:.4f}；同token量无cache时谷价 ¥{v["no_cache_off_peak_cny"]:.4f}、峰价 ¥{v["no_cache_peak_cny"]:.4f}。']
    else:
        lines += ["","**当前没有完整计划的可靠总报价**：部分必要分层缺少完整灰测样本，或存在证据／能力问题。不得用未覆盖分层的零值补出总价。"]
    lines += ["","独立case少于8时不报告 bootstrap 95% 区间；灰测固定候选本身也不是生产总体的随机样本。各格请求、tokens、缓存命中及费用的 min/mean/median/P90/max，完整失败支出、分层与来源哈希见 cost_report.json。",""]
    lines.extend("- "+x for x in projection["caveats"])
    return "\n".join(lines)+"\n"

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out",type=Path);parser.add_argument("--report-dir",type=Path)
    args=parser.parse_args(argv);report=collect(args.out)
    destination=(args.report_dir or args.out).resolve();destination.mkdir(parents=True,exist_ok=True)
    (destination/"cost_report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    (destination/"COST_REPORT.md").write_text(markdown(report),encoding="utf8")
    print(json.dumps({"report":str(destination/"cost_report.json"),"gray_spend":report["gray_spend"],
        "formal_plan":report["formal_plan"],"projection":{k:report["cost_projection"][k] for k in ("covered_executable_cells","uncovered_executable_cells","full_estimate_cny")}},ensure_ascii=False))
    return 1 if report["evidence_errors"] else 0

if __name__=="__main__":raise SystemExit(main())
