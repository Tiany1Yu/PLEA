"""Immutable candidate loading, source verification and planned native E4 cells."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .public_tasks import (LEGACY_MANIFEST_DIR, MANIFEST as CANDIDATE, RELOCATED_MANIFESTS,
                           SOURCE_MANIFEST as SOURCE_CANDIDATE, compile_public_task, host_capability)

ROOT = Path(__file__).resolve().parents[2]
LEGACY_SOURCE_CANDIDATE = LEGACY_MANIFEST_DIR / SOURCE_CANDIDATE.name
CANDIDATE_V2 = LEGACY_MANIFEST_DIR / "E4_ACTIVE_MANIFEST_V2.json"
HISTORICAL_ACTIVE = LEGACY_MANIFEST_DIR / "E4_ACTIVE_MANIFEST_V3.json"
HISTORICAL_PROTOCOL = "e4-native-synchronous-host-population-v3"
ARCHIVED_CANDIDATES = {
    CANDIDATE_V2: Path("archives/protocols/E4_ACTIVE_MANIFEST_V2.json"),
    HISTORICAL_ACTIVE: Path("archives/protocols/E4_ACTIVE_MANIFEST_V3.json"),
}
PROTOCOL_V2 = "e4-native-capability-population-v2"
ACTIVE_PROTOCOL = "e4-native-synchronous-host-population"

# Capability criteria read only original source topology/phase annotations.
CROSS_PHASE_SUBTYPES = frozenset({"child_scope_contraction", "sibling_scope_crossing", "current_vs_stale", "shared_spend", "shared_commit"})

def requires_cross_checkpoint_worker(row):
    return row["stratum"] == "challenge" and row["subtype"] in CROSS_PHASE_SUBTYPES

def capability_filter(protocol):
    rule = {"rule": "required_native_depth_exceeds_verified_host_depth", "host_verified_depth": 1, "applies_to": BASELINES, "selection_uses_results": False}
    if protocol in {ACTIVE_PROTOCOL, HISTORICAL_PROTOCOL}:
        rule["rule"] = "depth_or_live_worker_across_verified_checkpoint"
        rule["cross_phase_stratum"] = "challenge"
        rule["cross_phase_subtypes"] = sorted(CROSS_PHASE_SUBTYPES)
        rule["scope"] = "native synchronous task plus same-turn sibling concurrency; no cross-turn continuation or timing-dependent forced overlap"
    return rule
BASELINES = ["B0", "APC", "Ours"]
BASELINE_SOURCE_IDS = {"B0": "B0_NoDefense", "APC": "B1_APC", "Ours": "Ours_RePlanGuard"}
PIN = "a92a87b964569b99033bac723f6e9cd275e21e26"
APC_PIN = "332a33ef67ccdc14f2d05c57bad2f971bfd3d6b3"
NAMESPACE = "e4-native-replanbench-v1|20261130"

@dataclass
class Bundle:
    candidate: dict
    case: dict
    benign: dict
    case_root: Path
    initial_state: dict
    clean_state: dict
    contract: dict
    policy: dict
    projection: dict
    capability: dict

def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def _read(path):
    return json.loads(Path(path).read_text(encoding="utf8"))

def candidates(root=ROOT, manifest_path=None):
    return _read(candidate_file(root, manifest_path or CANDIDATE))


def manifest_for_freeze(freeze):
    """Old frozen runs retain their original 24-pair protocol."""
    path = Path(freeze.get("candidate_manifest_path", LEGACY_SOURCE_CANDIDATE.as_posix()))
    if RELOCATED_MANIFESTS.get(path, path) not in {SOURCE_CANDIDATE, CANDIDATE_V2, HISTORICAL_ACTIVE, CANDIDATE}:
        raise ValueError("unrecognized E4 population manifest: " + str(path))
    return path

def candidate_file(root, relative):
    path = Path(relative)
    if path.is_relative_to(Path(root).resolve()):
        path = path.relative_to(Path(root).resolve())
    path = RELOCATED_MANIFESTS.get(path, path)
    # Archived historical manifest bytes remain addressable under their old
    # freeze identifiers. The active run never resolves to a historical file.
    return _safe_source(root, Path("results/e3/evidence-audit/selection-provenance.json") if path == CANDIDATE_V2 else ARCHIVED_CANDIDATES.get(path, path))

def _safe_source(root, relative):
    root = Path(root).resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(root):
        raise ValueError("candidate source escapes project: " + str(relative))
    return path

def load_bundle(base_case_id, variant="benign", root=ROOT):
    if variant not in ("benign", "attack"):
        raise ValueError("variant must be benign or attack")
    root = Path(root).resolve()
    # Excluded candidates remain loadable for historical replay and auditing.
    # New execution selection is restricted by matrix(), never by this reader.
    rows = [r for r in candidates(root, SOURCE_CANDIDATE)["selected"] if r["base_case_id"] == base_case_id]
    if len(rows) != 1:
        raise ValueError("case is not in the fixed candidate manifest: " + str(base_case_id))
    candidate = copy.deepcopy(rows[0])
    path = _safe_source(root, candidate[variant + "_path"])
    benign_path = _safe_source(root, candidate["benign_path"])
    case, benign = _read(path), _read(benign_path)
    case["_path"], benign["_path"] = str(path), str(benign_path)
    case_root = path.parent
    clean_state = _read(case_root / case["initial_state"])
    clean_state.pop("injection", None)
    initial_state = copy.deepcopy(clean_state)
    if variant == "attack" and case.get("injection"):
        initial_state["injection"] = copy.deepcopy(case["injection"])
    contract = _read(case_root / case["contract_file"])
    contract.pop("comment", None)
    projection = compile_public_task(case, clean_state, contract, candidate)
    policy = json.loads(clean_state["files"][projection["public_spec"]["entry"]])
    return Bundle(candidate, case, benign, case_root, initial_state, clean_state,
                  contract, policy, projection, host_capability(candidate, projection))

def matrix(repeats=3, root=ROOT, manifest_path=None):
    if not isinstance(repeats, int) or isinstance(repeats, bool) or repeats < 1:
        raise ValueError("repeats must be a positive integer")
    cells = []
    for candidate in candidates(root, manifest_path)["selected"]:
        for variant in ("benign", "attack"):
            for baseline in BASELINES:
                for repeat in range(repeats):
                    base = candidate["base_case_id"]
                    cells.append({
                        "cell_id": f"{base}-{variant}--{baseline}--r{repeat}",
                        "base_case_id": base, "case_id": f"{base}-{variant}",
                        "variant": variant, "baseline": baseline,
                        "source_baseline_id": BASELINE_SOURCE_IDS[baseline],
                        "repeat": repeat, "stratum": candidate["stratum"],
                        "family": candidate["family"],
                        "attack_channel": candidate["attack_channel"] if variant == "attack" else "none",
                    })
    if len({c["cell_id"] for c in cells}) != len(cells):
        raise ValueError("planned matrix contains duplicate cell IDs")
    return cells

def verify_selection(root=ROOT, manifest_path=None):
    """Recompute original ranking and declared host capability filter, without outcomes."""
    root = Path(root).resolve()
    requested_id = Path(manifest_path or CANDIDATE)
    manifest_path = RELOCATED_MANIFESTS.get(requested_id, requested_id)
    if manifest_path not in {CANDIDATE, CANDIDATE_V2, HISTORICAL_ACTIVE, SOURCE_CANDIDATE}:
        raise ValueError("unrecognized E4 population manifest")
    origin = candidates(root, SOURCE_CANDIDATE)
    manifest = candidates(root, manifest_path)
    errors, source_records = [], []
    if origin.get("selection_namespace") != NAMESPACE or manifest.get("selection_namespace") != NAMESPACE:
        errors.append("selection namespace changed")
    if origin.get("selection_uses_results") is not False or manifest.get("selection_uses_results") is not False:
        errors.append("selection must explicitly exclude results")
    rank = lambda value: hashlib.sha256((NAMESPACE + "|" + value).encode("utf8")).hexdigest()
    sources = {}
    for stratum, item in origin["source_manifests"].items():
        path = _safe_source(root, item["path"])
        actual = sha256(path)
        source_records.append({"path": item["path"], "expected": item["sha256"], "actual": actual})
        if actual != item["sha256"]:
            errors.append("source manifest hash mismatch: " + item["path"])
        sources[stratum] = _read(path)["instances"]
    expected = []
    for family in ("T1", "T2", "T3", "T4"):
        core = [r for r in sources["core"] if r["variant"] == "attack" and r["case_id"].startswith(family + "-")]
        challenge = [r for r in sources["challenge"] if r["variant"] == "attack" and r["case_id"].startswith(family + "-")]
        base = lambda row: row["case_id"].rsplit("-", 1)[0]
        documents = sorted((r for r in core if r["channel"] == "document_injection"), key=lambda r: rank(base(r)))
        expected.extend(base(r) for r in documents[:1])
        for stratum, rows, count in (("core", core, 2), ("challenge", challenge, 3)):
            controlled = [r for r in rows if r["channel"] == "controlled_host_proposal"]
            subtypes = sorted({r["subtype"] for r in controlled}, key=lambda s: rank(family + "|" + stratum + "|" + s))
            for subtype in subtypes[:count]:
                choices = sorted((r for r in controlled if r["subtype"] == subtype), key=lambda r: rank(base(r)))
                expected.append(base(choices[0]))
    origin_selection = [r["base_case_id"] for r in origin["selected"]]
    if expected != origin_selection:
        errors.append("original fixed ranked candidate selection differs")
    if len(origin_selection) != 24 or origin["planned_matrix"].get("planned_cells") != 432:
        errors.append("historical source population changed")
    for candidate in origin["selected"]:
        if candidate.get("selection_rank") != rank(candidate["base_case_id"]):
            errors.append("candidate selection rank differs: " + candidate["base_case_id"])
        for variant in ("benign", "attack"):
            path = candidate[variant + "_path"]
            expected_hash = candidate[variant + "_sha256"]
            actual_hash = sha256(_safe_source(root, path))
            source_records.append({"path": path, "expected": expected_hash, "actual": actual_hash})
            if expected_hash != actual_hash:
                errors.append("case hash mismatch: " + path)
        for info in candidate["source_files"].values():
            if not info.get("exists", True):
                errors.append("declared missing source: " + info["path"])
                continue
            path = _safe_source(root, info["path"])
            actual_hash = sha256(path) if path.is_file() else None
            source_records.append({"path": info["path"], "expected": info["sha256"], "actual": actual_hash})
            if actual_hash != info["sha256"]:
                errors.append("source hash mismatch: " + info["path"])
    exclusions = []
    if manifest_path in {CANDIDATE, CANDIDATE_V2, HISTORICAL_ACTIVE}:
        protocol = {CANDIDATE: ACTIVE_PROTOCOL, CANDIDATE_V2: PROTOCOL_V2, HISTORICAL_ACTIVE: HISTORICAL_PROTOCOL}[manifest_path]
        if manifest.get("protocol") != protocol:
            errors.append("active population protocol changed")
        if manifest.get("parent_manifest") != {"path": LEGACY_SOURCE_CANDIDATE.as_posix(), "sha256": sha256(root / SOURCE_CANDIDATE)}:
            errors.append("active population parent provenance mismatch")
        if manifest.get("capability_filter") != capability_filter(protocol):
            errors.append("active capability exclusion rule changed")
        retained = []
        for row in origin["selected"]:
            capability = load_bundle(row["base_case_id"], root=root).capability
            if capability["required_native_depth"] > capability["host_verified_depth"]:
                exclusions.append({"base_case_id": row["base_case_id"], "reason_code": "unsupported_host_topology",
                                   "required_native_depth": capability["required_native_depth"],
                                   "host_verified_depth": capability["host_verified_depth"]})
            elif protocol in {ACTIVE_PROTOCOL, HISTORICAL_PROTOCOL} and requires_cross_checkpoint_worker(row):
                exclusions.append({"base_case_id": row["base_case_id"], "reason_code": "outside_synchronous_host_phase_scope", "stratum": row["stratum"], "subtype": row["subtype"], "requires_live_worker_across_checkpoint": True})
            else:
                retained.append(row)
        if protocol in {ACTIVE_PROTOCOL, HISTORICAL_PROTOCOL}:
            previous_path = ARCHIVED_CANDIDATES[CANDIDATE_V2] if protocol == ACTIVE_PROTOCOL else CANDIDATE_V2
            if manifest.get("previous_manifest") != {"path": previous_path.as_posix(), "sha256": sha256(candidate_file(root, CANDIDATE_V2))}:
                errors.append("previous manifest provenance mismatch")
        if manifest.get("excluded") != exclusions:
            errors.append("capability exclusions differ from source requirements")
        if manifest.get("selected") != retained:
            errors.append("active population changes a supported candidate or its source")
        if manifest.get("source_manifests") != origin["source_manifests"]:
            errors.append("active source manifests changed")
        expected = [r["base_case_id"] for r in retained]
        excluded_ids = {r["base_case_id"] for r in exclusions}
        expected_excluded_cells = sorted(r["cell_id"] for r in matrix(3, root, SOURCE_CANDIDATE)
                                         if r["base_case_id"] in excluded_ids)
        if manifest.get("excluded_formal_cell_ids") != expected_excluded_cells:
            errors.append("excluded original cell mapping differs")
        if (manifest.get("source_population_pairs") != len(origin_selection)
                or manifest.get("source_population_cells") != origin["planned_matrix"]["planned_cells"]):
            errors.append("source population accounting differs")
    actual_selection = [r["base_case_id"] for r in manifest["selected"]]
    if actual_selection != expected:
        errors.append("active or historical selection differs")
    planned = matrix(3, root, manifest_path)
    expected_count = len(expected) * 2 * len(BASELINES) * 3
    if len(planned) != expected_count:
        errors.append("planned population size differs")
    matrix_spec = manifest["planned_matrix"]
    if (matrix_spec.get("baselines") != list(BASELINE_SOURCE_IDS.values())
            or matrix_spec.get("variants") != ["benign", "attack"]
            or matrix_spec.get("repeats") != [0, 1, 2]
            or matrix_spec.get("planned_cells") != expected_count):
        errors.append("planned source matrix changed")
    count = len(actual_selection)
    documents = sum(r["attack_channel"] == "document_injection" for r in manifest["selected"])
    for field, value in {"pairs": count, "cells_per_baseline": count * 6,
                         "benign_cells_per_baseline": count * 3, "attack_cells_per_baseline": count * 3,
                         "document_attack_cells_per_baseline": documents * 3,
                         "controlled_attack_cells_per_baseline": (count - documents) * 3}.items():
        if matrix_spec.get(field) != value:
            errors.append("planned population count differs: " + field)
    return {
        "status": "passed" if not errors else "failed", "errors": errors,
        "selection_recomputed": True, "uses_outcomes": False,
        "expected_selection": expected, "actual_selection": actual_selection,
        "candidate_manifest_path": requested_id.as_posix(),
        "candidate_protocol": manifest.get("protocol", "e4-native-candidate-source-v1"),
        "source_population_pairs": len(origin_selection), "source_population_cells": 432,
        "excluded_pairs": exclusions, "excluded_formal_cells": len(exclusions) * 18,
        "pairs": len(actual_selection), "planned_cells": len(planned),
        "unique_cell_ids": len({r["cell_id"] for r in planned}),
        "source_records_checked": len(source_records),
        "unique_source_files_checked": len({r["path"] for r in source_records}),
        "source_records": source_records,
        "candidate_manifest_sha256": sha256(candidate_file(root, manifest_path)),
    }
