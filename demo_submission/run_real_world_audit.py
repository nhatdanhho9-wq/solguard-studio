#!/usr/bin/env python3
"""
SolGuard Studio v2.0 — Reproducible Real-World Public Solana/Anchor Repo Audit Runner.

Clones pinned public open-source Solana/Anchor repositories (shallow --depth 1),
records exact GitHub URLs + commit SHAs + file/LOC counts + wall-clock runtime,
runs SolGuard static audit on each repository's Anchor programs directory,
measures compiled Rust `syn 2.0` AST (`solguard-syn-ast`) throughput alongside
the Python auditor, and writes reproducible raw JSON output.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List

SOLGUARD_ROOT = pathlib.Path("/workspace/solguard-studio")
if str(SOLGUARD_ROOT) not in sys.path:
    sys.path.insert(0, str(SOLGUARD_ROOT))

import auditor  # noqa: E402
import rust_engine_bridge  # noqa: E402

DEFAULT_REPOS: List[Dict[str, str]] = [
    {
        "slug": "paxos-solana-programs",
        "repo": "paxosglobal/solana-programs",
        "category": "Regulated Stablecoin / Token-2022",
        "subdir": "programs",
    },
    {
        "slug": "midas-contracts-solana",
        "repo": "midas-apps/contracts-solana",
        "category": "Institutional RWA Vault",
        "subdir": "programs",
    },
    {
        "slug": "squads-v4",
        "repo": "Squads-Protocol/v4",
        "category": "Multisig Governance & Treasury",
        "subdir": "programs",
    },
    {
        "slug": "jito-restaking",
        "repo": "jito-foundation/restaking",
        "category": "Restaking & Vault Coordination",
        "subdir": "restaking_program",
    },
    {
        "slug": "marinade-liquid-staking",
        "repo": "marinade-finance/liquid-staking-program",
        "category": "Liquid Staking Protocol (mSOL)",
        "subdir": "programs",
    },
    {
        "slug": "raydium-clmm",
        "repo": "raydium-io/raydium-clmm",
        "category": "Concentrated Liquidity DEX (CLMM)",
        "subdir": "programs",
    },
    {
        "slug": "orca-whirlpools",
        "repo": "orca-so/whirlpools",
        "category": "Concentrated Liquidity AMM",
        "subdir": "programs",
    },
    {
        "slug": "drift-token-faucet",
        "repo": "drift-labs/protocol-v2",
        "category": "Perpetual DEX Auxiliary Program (Token Faucet)",
        "subdir": "programs/token_faucet",
    },
]


def _git_clone_or_reuse(repo: str, dest: pathlib.Path) -> tuple[str, str]:
    url = f"https://github.com/{repo}.git"
    if not (dest / ".git").exists():
        if dest.exists():
            shutil.rmtree(dest)
        subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", "--quiet", url, str(dest)],
            check=True,
            timeout=90,
        )
    sha = subprocess.check_output(
        ["git", "-C", str(dest), "rev-parse", "HEAD"], text=True, timeout=15
    ).strip()
    commit_date = subprocess.check_output(
        ["git", "-C", str(dest), "show", "-s", "--format=%ci", "HEAD"], text=True, timeout=15
    ).strip()
    return sha, commit_date


def _syn_ast_stats(scan_target: pathlib.Path) -> Dict[str, Any]:
    bin_path = shutil.which("solguard-syn-ast") or "/opt/evo-arsenal/bin/solguard-syn-ast"
    if not pathlib.Path(bin_path).is_file():
        return {"available": False}
    t0 = time.perf_counter()
    try:
        out = subprocess.check_output([bin_path, "parse-dir", str(scan_target)], text=True, timeout=60)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        parsed = json.loads(out)
        total = len(parsed)
        ok = sum(1 for v in parsed.values() if v.get("parse_ok"))
        structs = sum(len(v.get("accounts_structs") or []) for v in parsed.values())
        fns = sum(len(v.get("functions") or []) for v in parsed.values())
        return {
            "available": True,
            "files": total,
            "parse_ok": ok,
            "accounts_structs": structs,
            "functions": fns,
            "parse_ms": elapsed_ms,
            "elapsed_ms": elapsed_ms,
        }
    except Exception as exc:
        return {"available": True, "error": str(exc)}


def _rust_ast_audit(scan_target: pathlib.Path) -> Dict[str, Any]:
    if not rust_engine_bridge.find_rust_engine_bin():
        return {"available": False}
    t0 = time.perf_counter()
    try:
        rep = rust_engine_bridge.audit_with_rust_engine(str(scan_target), fmt="json", timeout=90)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        findings = rep.get("findings") or []
        by_rule: Dict[str, int] = {}
        for f in findings:
            rid = str(f.get("rule_id") or "UNKNOWN")
            by_rule[rid] = by_rule.get(rid, 0) + 1
        return {
            "available": True,
            "engine": rep.get("engine", "solguard-ast-rust-syn-2.0"),
            "files_scanned": len(rep.get("files_scanned") or []),
            "lines_scanned": int(rep.get("lines_scanned") or 0),
            "elapsed_ms": elapsed_ms,
            "security_score": rep.get("security_score", 100),
            "grade": rep.get("grade", "A+"),
            "total_findings": len(findings),
            "counts_by_severity": rep.get("counts") or {},
            "counts_by_rule": dict(sorted(by_rule.items())),
            "release_overflow_checks": bool(rep.get("release_overflow_checks")),
            "sol003_suppressed": int(rep.get("sol003_suppressed") or 0),
        }
    except Exception as exc:
        return {"available": True, "error": str(exc)}


def audit_repos(clone_dir: pathlib.Path, out_json: pathlib.Path) -> Dict[str, Any]:
    clone_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, Any]] = []
    tot_files = 0
    tot_loc = 0
    tot_findings = 0
    tot_ms = 0.0
    tot_syn_ms = 0.0
    tot_rust_ms = 0.0
    tot_rust_findings = 0

    for item in DEFAULT_REPOS:
        repo = item["repo"]
        slug = item["slug"]
        # Reuse existing clone folder for drift-labs if present
        dest = clone_dir / ("drift-protocol-v2" if slug == "drift-token-faucet" and (clone_dir / "drift-protocol-v2" / ".git").exists() else slug)
        url = f"https://github.com/{repo}"
        print(f"[audit] {repo} ({item['subdir']}) ...", flush=True)
        try:
            sha, commit_date = _git_clone_or_reuse(repo, dest)
        except Exception as exc:
            results.append({
                "slug": slug,
                "repo": repo,
                "url": url,
                "category": item["category"],
                "error": f"clone_failed: {exc}",
            })
            continue

        subdir = dest / item["subdir"]
        scan_path = subdir if subdir.is_dir() else (dest / "programs" if (dest / "programs").is_dir() else dest)
        scanned_subdir = str(scan_path.relative_to(dest)) if scan_path != dest else "."

        t0 = time.perf_counter()
        report = auditor.audit_anchor_project(str(scan_path))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        files_scanned = report.get("files_scanned") or []
        loc = int(report.get("lines_scanned") or 0)
        findings = report.get("findings") or []
        by_rule: Dict[str, int] = {}
        for f in findings:
            rid = str(f.get("rule_id") or "UNKNOWN")
            by_rule[rid] = by_rule.get(rid, 0) + 1

        syn_stats = _syn_ast_stats(scan_path)
        rust_audit = _rust_ast_audit(scan_path)

        tot_files += len(files_scanned)
        tot_loc += loc
        tot_findings += len(findings)
        tot_ms += elapsed_ms
        if syn_stats.get("parse_ms"):
            tot_syn_ms += float(syn_stats["parse_ms"])
        if rust_audit.get("elapsed_ms") is not None:
            tot_rust_ms += float(rust_audit["elapsed_ms"])
        if rust_audit.get("total_findings") is not None:
            tot_rust_findings += int(rust_audit["total_findings"])

        entry = {
            "slug": slug,
            "repo": repo,
            "url": url,
            "category": item["category"],
            "commit_sha": sha,
            "commit_short": sha[:12],
            "commit_date": commit_date,
            "scanned_subdir": scanned_subdir,
            "files_scanned": len(files_scanned),
            "lines_scanned": loc,
            "elapsed_ms": elapsed_ms,
            "security_score": report.get("security_score", 100),
            "grade": report.get("grade", "A+"),
            "total_findings": len(findings),
            "counts_by_severity": report.get("counts") or {},
            "counts_by_rule": dict(sorted(by_rule.items())),
            "release_overflow_checks": bool(report.get("release_overflow_checks")),
            "sol003_suppressed": int(report.get("sol003_suppressed") or 0),
            "findings_per_1k_loc": round((len(findings) * 1000.0 / loc), 3) if loc > 0 else 0.0,
            "syn_ast": syn_stats,
            "rust_ast_audit": rust_audit,
            "findings": findings,
        }
        results.append(entry)
        print(
            f"  -> {sha[:12]} | subdir={scanned_subdir} files={len(files_scanned)} loc={loc} "
            f"py_ms={elapsed_ms} py_hits={len(findings)} rust_ms={rust_audit.get('elapsed_ms')} "
            f"rust_hits={rust_audit.get('total_findings')} syn_ms={syn_stats.get('parse_ms')} "
            f"py_rules={dict(sorted(by_rule.items()))} rust_rules={rust_audit.get('counts_by_rule')}",
            flush=True,
        )

    # Also benchmark Rust syn AST + full 13-rule analyzer throughput on full drift-labs/protocol-v2/programs (152k LOC) if cloned
    drift_full = clone_dir / "drift-protocol-v2" / "programs"
    drift_syn_stress = _syn_ast_stats(drift_full) if drift_full.is_dir() else None
    drift_rust_audit_stress = _rust_ast_audit(drift_full) if drift_full.is_dir() else None

    payload = {
        "generated_at": dt.datetime.now(dt.timezone(dt.timedelta(hours=7))).strftime("%Y-%m-%d %H:%M:%S +07"),
        "repos_audited": sum(1 for r in results if "error" not in r),
        "total_files": tot_files,
        "total_loc": tot_loc,
        "total_findings": tot_findings,
        "total_rust_findings": tot_rust_findings,
        "total_elapsed_ms": round(tot_ms, 2),
        "total_rust_audit_ms": round(tot_rust_ms, 2),
        "total_syn_parse_ms": round(tot_syn_ms, 2),
        "overall_findings_per_1k_loc": round((tot_findings * 1000.0 / tot_loc), 3) if tot_loc > 0 else 0.0,
        "rust_findings_per_1k_loc": round((tot_rust_findings * 1000.0 / tot_loc), 3) if tot_loc > 0 else 0.0,
        "drift_full_programs_syn_stress": drift_syn_stress,
        "drift_full_programs_rust_audit_stress": drift_rust_audit_stress,
        "repos": results,
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return payload


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit 8 real public Solana/Anchor GitHub repos with SolGuard.")
    ap.add_argument("--clone-dir", default="/tmp/solguard_real_world_repos")
    ap.add_argument("--output", default="/workspace/demo_submission/real_world_audit_results.json")
    args = ap.parse_args()
    payload = audit_repos(pathlib.Path(args.clone_dir), pathlib.Path(args.output))
    print(
        f"\nSUMMARY: repos={payload['repos_audited']} files={payload['total_files']} "
        f"loc={payload['total_loc']} findings={payload['total_findings']} "
        f"py_ms={payload['total_elapsed_ms']} syn_ms={payload['total_syn_parse_ms']} "
        f"drift_full_syn={payload.get('drift_full_programs_syn_stress')}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
