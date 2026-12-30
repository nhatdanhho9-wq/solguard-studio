#!/usr/bin/env python3
"""Comprehensive verification suite for compiled Rust syn 2.0 `solguard-ast` engine."""
from __future__ import annotations

import json
import pathlib
import sys
import time
from typing import Any, Dict, Set

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import auditor
from rust_engine_bridge import (
    audit_source_with_rust_engine,
    audit_with_rust_engine,
    find_rust_engine_bin,
    get_rust_engine_rules,
)

ALL_RULES_V1 = [f"SOL-{i:03d}" for i in range(1, 11)]
ALL_RULES_V2 = [f"SOL-{i:03d}" for i in range(1, 14)]


def prf(tp: int, fp: int, fn: int) -> Dict[str, Any]:
    p = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    r = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p * 100, 1), "recall": round(r * 100, 1), "f1": round(f1 * 100, 1)}


def test_core_parity() -> None:
    vuln = audit_source_with_rust_engine(auditor.SAMPLE_VULNERABLE_VAULT, "vulnerable_vault.rs")
    vuln_rules = {f["rule_id"] for f in vuln["findings"]}
    for req in ("SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-006", "SOL-007"):
        assert req in vuln_rules, f"Missing {req} on SAMPLE_VULNERABLE_VAULT: {vuln_rules}"
    assert vuln["security_score"] <= 20 and vuln["grade"] == "F"
    assert vuln["account_graph"]["structs"], "Expected non-empty account_graph.structs"
    assert all(f.get("fix_preview") and f.get("attack_path") for f in vuln["findings"])

    sec = audit_source_with_rust_engine(auditor.SAMPLE_SECURE_VAULT, "secure_vault.rs")
    assert sec["total_findings"] == 0, f"Unexpected FP on SAMPLE_SECURE_VAULT: {sec['findings']}"
    assert sec["security_score"] == 100 and sec["grade"] == "A+"

    # SARIF 2.1.0 validation
    sarif = audit_with_rust_engine({"vulnerable_vault.rs": auditor.SAMPLE_VULNERABLE_VAULT}, fmt="sarif")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 13
    assert len(sarif["runs"][0]["results"]) == vuln["total_findings"]

    # Diff validation
    diff_txt = audit_with_rust_engine({"vulnerable_vault.rs": auditor.SAMPLE_VULNERABLE_VAULT}, fmt="diff")
    assert "--- a/vulnerable_vault.rs" in diff_txt and "+++ b/vulnerable_vault.rs" in diff_txt

    print(f"[PASS] Core parity + SARIF 2.1.0 + unified diff + AccountGraph (rules={len(get_rust_engine_rules())})")


def test_real_corpus() -> None:
    rc_dir = ROOT / "benchmark_sandbox" / "real_corpus"
    t0 = time.perf_counter()
    res = audit_with_rust_engine(str(rc_dir), fmt="json")
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    findings = res["findings"]
    print(
        f"[CORPUS] files={len(res['files_scanned'])} loc={res['lines_scanned']} "
        f"findings={len(findings)} parse_warnings={len(res.get('parse_warnings', []))} elapsed_ms={ms}"
    )
    for w in res.get("parse_warnings", []):
        print(f"  WARN: {w}")
    for f in findings:
        print(f"  - [{f['rule_id']}] {f['severity']} {f['file']}:{f['line']} :: {f['title']} | {f['snippet']}")
    set_auth_hits = {
        (f["rule_id"], f["line"])
        for f in findings
        if str(f["file"]).endswith("set_authority.rs")
    }
    assert ("SOL-008", 87) in set_auth_hits and ("SOL-008", 89) in set_auth_hits, (
        f"Missing genuine set_authority.rs:87,89 hits: {findings}"
    )
    assert len(findings) <= 8, f"Real corpus noise too high ({len(findings)} > 8)!"
    print(f"[PASS] Real corpus gate passed ({len(findings)} <= 8 findings in {ms} ms)")


def test_labeled_benchmark() -> None:
    ds_dir = ROOT / "benchmark" / "cases"
    cases = []
    for gt_path in sorted(ds_dir.rglob("ground_truth.json")):
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
        gt["_dir"] = str(gt_path.parent)
        cases.append(gt)

    t0 = time.perf_counter()
    per_rule = {r: {"tp": 0, "fp": 0, "fn": 0} for r in ALL_RULES_V2}
    idio = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    sealevel_idio = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    v2_all_idio = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}

    # Map sealevel attack classes to v2 rules for full-coverage reporting
    v2_expected_map = {
        "4-initialization__insecure": {"SOL-012"},
        "6-duplicate-mutable-accounts__insecure": {"SOL-011"},
        "10-sysvar-address-checking__insecure": {"SOL-013"},
    }

    details = []
    for gt in cases:
        res = audit_with_rust_engine(gt["_dir"], fmt="json")
        detected: Set[str] = {f["rule_id"] for f in res["findings"]}
        expected: Set[str] = set(gt.get("expected_rules") or [])
        is_vuln = bool(gt.get("is_vulnerable"))
        in_scope = bool(gt.get("in_scope", True))
        suite = str(gt.get("suite") or "")
        variant = str(gt.get("variant") or "")
        cid = gt["case_id"]

        # V1 10-rule in-scope idiomatic metrics (subset where expected <= SOL-010)
        det_v1 = detected & set(ALL_RULES_V1)
        is_idiomatic = (suite != "sealevel_attacks") or variant.startswith("insecure") or variant == "recommended"

        if in_scope and is_idiomatic:
            if is_vuln:
                for r in expected:
                    if r in per_rule:
                        per_rule[r]["tp" if r in detected else "fn"] += 1
                if expected <= set(ALL_RULES_V1):
                    hit = bool(expected & det_v1) if expected else bool(det_v1)
                    idio["tp" if hit else "fn"] += 1
            else:
                for r in detected:
                    if r in per_rule:
                        per_rule[r]["fp"] += 1
                idio["fp" if det_v1 else "tn"] += 1

        # V2 full 13-rule idiomatic metrics (all 11 Sealevel Attack classes + solguard_extended + solguard_v2)
        if is_idiomatic:
            exp_v2 = expected | v2_expected_map.get(cid, set())
            if is_vuln:
                hit_v2 = bool(exp_v2 & detected) if exp_v2 else bool(detected)
                v2_all_idio["tp" if hit_v2 else "fn"] += 1
                if suite == "sealevel_attacks":
                    sealevel_idio["tp" if hit_v2 else "fn"] += 1
            else:
                v2_all_idio["fp" if detected else "tn"] += 1
                if suite == "sealevel_attacks":
                    sealevel_idio["fp" if detected else "tn"] += 1

        if (is_idiomatic and is_vuln and not (expected or v2_expected_map.get(cid, set())) & detected) or (is_idiomatic and not is_vuln and detected):
            details.append((cid, sorted(expected | v2_expected_map.get(cid, set())), sorted(detected)))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    print(f"\n[BENCHMARK] {len(cases)} cases scanned in {elapsed_ms} ms")
    print("  V1-Scope Idiomatic (SOL-001..010):", idio, prf(idio["tp"], idio["fp"], idio["fn"]))
    print("  V2-Full  Idiomatic (SOL-001..013, all 11 Sealevel + extended):", v2_all_idio, prf(v2_all_idio["tp"], v2_all_idio["fp"], v2_all_idio["fn"]))
    print("  Sealevel Attacks Idiomatic (11/11 classes):", sealevel_idio, prf(sealevel_idio["tp"], sealevel_idio["fp"], sealevel_idio["fn"]))
    print("  Per-Rule (SOL-001..013 In-Scope Idiomatic):")
    for r in ALL_RULES_V2:
        m = per_rule[r]
        print(f"    {r}: {prf(m['tp'], m['fp'], m['fn'])}")
    if details:
        print("  Remaining mismatches on idiomatic slice:")
        for cid, exp, det in details:
            print(f"    {cid}: expected={exp} detected={det}")


def main() -> int:
    print("Binary:", find_rust_engine_bin())
    test_core_parity()
    test_real_corpus()
    test_labeled_benchmark()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
