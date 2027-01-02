#!/usr/bin/env python3
"""SolGuard Studio v2.0.1 Web Server (Python stdlib, default 127.0.0.1:9188).

Serves:
- `/`                : SolGuard Studio v2.0 Workbench (Static Auditor + Attack-Path & Diff
                       Visualizer, Live GitHub Repo URL Auditor, 8-Tool Benchmark Explorer,
                       Mainnet RPC Inspector, Opt-In Local RTX 3060 GPU AI Triage, DX & Tests)
- `/inspector`       : Dedicated Read-Only Solana Mainnet / Token-2022 Authority Map
- `/pitch`           : Demo Day pitch deck
- `/api/*`           : Deterministic static audit, GitHub repo clone+audit, benchmark JSON,
                       real-world audits JSON, live Mainnet RPC, Markdown export, opt-in GPU triage
- `/downloads/*.vsix`: Packaged VS Code extension download
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

ROOT = pathlib.Path(__file__).resolve().parent
WORKSPACE_ROOT = ROOT.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import (
    SAMPLE_SECURE_VAULT,
    SAMPLE_VULNERABLE_VAULT,
    audit_anchor_project,
    audit_anchor_source,
)
from github_auditor import PRESET_GITHUB_REPOS, audit_github_repo
from gpu_triage import get_triage_health, triage_finding
from patch_suggester import suggest_patch
from rpc_inspector import PRESETS, inspect_solana_address
from rust_ast import parse_source
from rust_engine_bridge import (
    audit_source_with_rust_engine,
    audit_with_rust_engine,
    extract_account_graph,
    find_rust_engine_bin,
    get_rust_engine_rules,
)
from solguard_cli import RULES_CATALOG, TOOL_VERSION
from vsix_release import VSIX_PATH, read_vsix

MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB guard
EXT_BENCH_JSON = ROOT / "benchmark" / "external" / "external_comparison.json"
LABELED_BENCH_JSON = ROOT / "benchmark" / "results.json"
REAL_WORLD_JSON = (ROOT / "demo_submission" / "real_world_audit_results.json") if (ROOT / "demo_submission" / "real_world_audit_results.json").is_file() else (WORKSPACE_ROOT / "demo_submission" / "real_world_audit_results.json")
PITCH_PATH = ROOT / "demo_submission" / "DEMO_DAY_DECK.html"
HTML_ROUTES = {
    "/": ROOT / "index.html",
    "/index.html": ROOT / "index.html",
    "/inspector": ROOT / "inspector.html",
    "/inspector.html": ROOT / "inspector.html",
    "/pitch": PITCH_PATH,
}
STUDIO_VERSION = "2.0.1"


def _read_vsix() -> Optional[bytes]:
    return read_vsix(VSIX_PATH)


_GPU_HEALTH_CACHE: Dict[str, Any] = {"ts": 0.0, "data": None}
_GPU_HEALTH_TTL_S = 10.0


def _public_gpu_response(data: Dict[str, Any]) -> Dict[str, Any]:
    """Leave transport errors and the local service URL in the CLI only."""
    result = {k: v for k, v in data.items() if k not in ("endpoint", "error")}
    if data.get("error"):
        result["error"] = "Local GPU unavailable."
    return result


def _get_cached_gpu_health(force: bool = False) -> Dict[str, Any]:
    now = time.monotonic()
    if not force and _GPU_HEALTH_CACHE["data"] is not None and (now - _GPU_HEALTH_CACHE["ts"]) < _GPU_HEALTH_TTL_S:
        return _GPU_HEALTH_CACHE["data"]
    data = get_triage_health(timeout=1.5 if not force else 3.0)
    _GPU_HEALTH_CACHE["ts"] = now
    _GPU_HEALTH_CACHE["data"] = data
    return data


def _fallback_account_graph(files_map: Dict[str, str]) -> Dict[str, Any]:
    """Pure-Python fallback Account-Constraint graph if Rust syn binary is unavailable."""
    structs: List[Dict[str, Any]] = []
    instructions: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    for fname, src in files_map.items():
        parsed = parse_source(src, fname)
        for st in parsed.get("accounts_structs") or []:
            fields_out = []
            for f in st.get("fields") or []:
                raw_type = str(f.get("ty") or "")
                attrs = f.get("attrs") or []
                constraint_names = set()
                for attr in attrs:
                    constraint_names.update(attr.get("flags") or [])
                    constraint_names.update((attr.get("kv") or {}).keys())
                is_unchecked = any(tok in raw_type for tok in ("AccountInfo", "UncheckedAccount"))
                is_signer = ("Signer<" in raw_type) or ("signer" in constraint_names)
                is_mut = "mut" in constraint_names
                fields_out.append({
                    "name": f.get("name", ""),
                    "ty": raw_type,
                    "line": f.get("line", 1),
                    "is_mut": is_mut,
                    "is_signer": is_signer,
                    "is_unchecked": is_unchecked,
                    "has_check_comment": bool(f.get("has_check_comment")),
                    "constraints": sorted(constraint_names),
                })
                for attr in attrs:
                    raw_attr = str(attr.get("raw") or "")
                    for m in re.finditer(r"\bhas_one\s*=\s*([A-Za-z_][A-Za-z0-9_]*)", raw_attr):
                        edges.append({"from_struct": st["name"], "from_field": f["name"], "kind": "has_one", "to_target": m.group(1)})
                    for m in re.finditer(r"\bclose\s*=\s*([A-Za-z_][A-Za-z0-9_]*)", raw_attr):
                        edges.append({"from_struct": st["name"], "from_field": f["name"], "kind": "close", "to_target": m.group(1)})
            structs.append({"name": st["name"], "file": fname, "line": st.get("line", 1), "fields": fields_out})
        for fn in parsed.get("functions") or []:
            ctx_struct = None
            for p in fn.get("params") or []:
                pty = str(p.get("ty") or "")
                ctx_m = re.search(r"Context\s*<\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s*,\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*>", pty)
                if ctx_m:
                    ctx_struct = ctx_m.group(1)
                    break
            body = str(fn.get("body") or "")
            instructions.append({
                "name": fn.get("name", ""),
                "file": fname,
                "start_line": fn.get("start_line", 1),
                "end_line": fn.get("end_line", 1),
                "context_struct": ctx_struct,
                "is_program_instruction": ctx_struct is not None,
                "cpi_calls": [c for c in ("invoke", "invoke_signed", "CpiContext::new", "CpiContext::new_with_signer") if c in body],
            })
    return {"structs": structs, "instructions": instructions, "edges": edges}


def _safe_extract_account_graph(files_map: Dict[str, str]) -> Dict[str, Any]:
    if find_rust_engine_bin():
        try:
            return extract_account_graph(files_map)
        except Exception:
            pass
    return _fallback_account_graph(files_map)


def _attach_attack_path_targets(report: Dict[str, Any], account_graph: Optional[Dict[str, Any]]) -> None:
    """Populate concrete instruction/struct/field targets on findings using account_graph."""
    if not isinstance(account_graph, dict):
        return
    structs = account_graph.get("structs") or []
    instructions = account_graph.get("instructions") or []
    if not structs and not instructions:
        return

    ix_by_struct: Dict[str, str] = {}
    for ix in instructions:
        ctx_st = ix.get("context_struct")
        if ctx_st and ctx_st not in ix_by_struct and ix.get("name"):
            ix_by_struct[str(ctx_st)] = str(ix["name"])

    default_fn = str(report.get("filename") or "")
    single_file = len(report.get("files_scanned") or [default_fn]) <= 1

    for f in report.get("findings") or []:
        ap = f.get("attack_path")
        if not isinstance(ap, dict):
            continue
        if ap.get("instruction") and (ap.get("accounts_struct") or ap.get("vulnerable_field")):
            continue
        f_file = str(f.get("file") or default_fn)
        f_line = int(f.get("line") or 0)
        if f_line <= 0:
            continue

        matched_struct = None
        matched_field = None
        for st in structs:
            st_file = str(st.get("file") or "")
            if not single_file and st_file and f_file and st_file != f_file:
                continue
            for fl in st.get("fields") or []:
                fl_line = int(fl.get("line") or 0)
                if fl_line == f_line:
                    matched_struct = str(st.get("name") or "")
                    matched_field = str(fl.get("name") or "")
                    break
            if matched_field:
                break

        if matched_struct and matched_field:
            ap.setdefault("accounts_struct", matched_struct)
            ap.setdefault("vulnerable_field", matched_field)
            if not ap.get("instruction") and matched_struct in ix_by_struct:
                ap["instruction"] = ix_by_struct[matched_struct]
            continue

        for ix in instructions:
            ix_file = str(ix.get("file") or "")
            if not single_file and ix_file and f_file and ix_file != f_file:
                continue
            s_ln = int(ix.get("start_line") or 0)
            e_ln = int(ix.get("end_line") or 0)
            if s_ln > 0 and s_ln <= f_line <= max(e_ln, s_ln):
                if not ap.get("instruction") and ix.get("name"):
                    ap["instruction"] = str(ix["name"])
                if not ap.get("accounts_struct") and ix.get("context_struct"):
                    ap["accounts_struct"] = str(ix["context_struct"])
                break


def _enrich_findings_with_patches(
    report: Dict[str, Any],
    files_map: Dict[str, str],
    account_graph: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Attach deterministic unified Rust diffs + Attack-Path chains to every finding."""
    findings = report.get("findings") or []
    default_fn = report.get("filename") or (next(iter(files_map.keys())) if files_map else "lib.rs")
    for f in findings:
        fname = str(f.get("file") or default_fn)
        src = files_map.get(fname) or (next(iter(files_map.values())) if len(files_map) == 1 else "")
        patch = suggest_patch(src, f)
        # Preserve Rust-engine unified diff only when source was absent or patch_suggester did not decline auto-edit
        manual_only = bool(src) and patch.get("confidence") == "low" and not patch.get("patched_lines")
        if manual_only:
            f["fix_preview"] = ""
        elif f.get("fix_preview") and not patch.get("unified_diff"):
            patch["unified_diff"] = f["fix_preview"]
        f["patch"] = patch
        patch_ap = patch.get("attack_path") if isinstance(patch.get("attack_path"), dict) else {}
        if not isinstance(f.get("attack_path"), dict):
            f["attack_path"] = dict(patch_ap)
        else:
            ap = f["attack_path"]
            if not ap.get("mitigation"):
                ap["mitigation"] = patch_ap.get("mitigation") or f.get("fix") or ""
            if not ap.get("state_impact"):
                ap["state_impact"] = ap.get("impact") or patch_ap.get("state_impact") or ""
            if not ap.get("exploit_steps") and patch_ap.get("exploit_steps"):
                ap["exploit_steps"] = patch_ap["exploit_steps"]
            if not ap.get("missing_constraint") and patch_ap.get("missing_constraint"):
                ap["missing_constraint"] = patch_ap["missing_constraint"]
    _attach_attack_path_targets(report, account_graph or report.get("account_graph"))
    report["patches_generated"] = len(findings)
    return report


def _safe_md_filename(target_name: str) -> str:
    stem = pathlib.Path(target_name or "solguard").stem
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-._") or "solguard"
    return f"{cleaned}-audit-report.md"


def _md_escape_cell(text: str) -> str:
    s = str(text).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    s = s.replace("\\", "\\\\").replace("|", "\\|")
    return s.strip()


def _md_code_fence(snippet: str, lang: str = "rust") -> list[str]:
    runs = [len(m.group(0)) for m in re.finditer(r"`+", snippet)]
    fence = "`" * max(3, (max(runs) + 1) if runs else 3)
    return [f"{fence}{lang}", snippet, fence]


def _wants_rust_engine(engine: str) -> bool:
    """Resolve unified engine parameter (`rust`, `rust-syn`, `auto`, `python`)."""
    choice = (engine or "python").strip().lower()
    return choice in ("rust", "rust-syn", "auto") and find_rust_engine_bin() is not None


def _valid_export_report(report: object) -> bool:
    """Only render complete summaries whose counts agree with their findings."""
    if not isinstance(report, dict) or report.get("ok", True) is not True or report.get("error"):
        return False
    files = report.get("files_scanned")
    if (not isinstance(files, list) or not files
            or not all(isinstance(name, str) and name.strip() for name in files)
            or len(set(files)) != len(files) or report.get("files_count", len(files)) != len(files)):
        return False
    findings = report.get("findings")
    if not isinstance(findings, list) or report.get("total_findings") != len(findings):
        return False
    for n in (report["total_findings"], report.get("lines_scanned"),
              report.get("sol003_suppressed", 0)):
        if type(n) is not int or n < 0:
            return False
    repo = report.get("repo", {})
    if (not isinstance(repo, dict) or not isinstance(repo.get("truncated", False), bool)
            or not isinstance(repo.get("scope_warnings", []), list)
            or not all(isinstance(w, str) for w in repo.get("scope_warnings", []))
            or not isinstance(report.get("scope_warnings", []), list)
            or not all(isinstance(w, str) for w in report.get("scope_warnings", []))
            or not isinstance(report.get("parse_warnings", []), list)
            or not all(isinstance(w, str) for w in report.get("parse_warnings", []))):
        return False
    score = report.get("security_score")
    if report.get("grade") == "REVIEW":
        if ("security_score" not in report or score is not None
                or not (report.get("scope_warnings") or report.get("parse_warnings")
                        or report.get("sol003_suppressed") or repo.get("truncated") or repo.get("scope_warnings"))):
            return False
    elif type(score) is not int or not 0 <= score <= 100 or not report.get("grade"):
        return False
    counts = dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW"), 0)
    for f in findings:
        if (not isinstance(f, dict) or not f.get("rule_id") or f.get("severity") not in tuple(counts)
                or not isinstance(f.get("snippet") or "", str)
                or not isinstance(f.get("patch") or {}, dict)
                or not isinstance((f.get("patch") or {}).get("unified_diff") or "", str)):
            return False
        counts[f["severity"]] += 1
    return report.get("counts") == counts and all(type(v) is int for v in report["counts"].values())


def format_markdown_report(report: dict) -> str:
    """Render a deterministic SolGuard audit dict into a structured Markdown report."""
    files_scanned = report.get("files_scanned") or []
    primary = report.get("filename") or (files_scanned[0] if files_scanned else "<empty>")
    score = report.get("security_score", 0)
    grade = report.get("grade", "F")
    lines_scanned = report.get("lines_scanned", 0)
    total_findings = report.get("total_findings", 0)
    counts = report.get("counts") or {}
    findings = report.get("findings") or []

    rule_counts: dict[str, int] = {}
    for f in findings:
        rid = str(f.get("rule_id") or "")
        rule_counts[rid] = rule_counts.get(rid, 0) + 1

    engine_tag = str(report.get("engine_used") or report.get("engine") or "").lower()
    use_rust_catalog = ("rust" in engine_tag) or any(
        rid not in {r["id"] for r in RULES_CATALOG} for rid in rule_counts
    )
    active_rules = list(RULES_CATALOG)
    if use_rust_catalog and find_rust_engine_bin():
        try:
            rr = get_rust_engine_rules()
            if rr:
                active_rules = [
                    {
                        "id": r.get("id") or r.get("rule_id") or "",
                        "name": r.get("name") or r.get("title") or r.get("id") or r.get("rule_id") or "",
                        "severity": r.get("severity", "MEDIUM"),
                    }
                    for r in rr
                ]
        except Exception:
            pass
    engine_desc = (
        f"SolGuard v{TOOL_VERSION} Rust `syn 2.0` AST ({len(active_rules)} deterministic Anchor rules)"
        if use_rust_catalog
        else f"SolGuard v{TOOL_VERSION} {engine_tag or 'python-stdlib'} ({len(active_rules)} deterministic Anchor rules)"
    )

    target_label = (
        f"`{primary}`" if len(files_scanned) == 1 else f"{len(files_scanned)} files (`{primary}` + {len(files_scanned) - 1} more)"
    )
    if not files_scanned:
        target_label = "No source files"
    repo_meta = report.get("repo") if isinstance(report.get("repo"), dict) else None
    repo_line = None
    if repo_meta and repo_meta.get("slug"):
        r_slug = str(repo_meta.get("slug"))
        r_url = str(repo_meta.get("url") or f"https://github.com/{r_slug}")
        r_sha = str(repo_meta.get("commit_short") or str(repo_meta.get("commit_sha") or "")[:12])
        r_sub = str(repo_meta.get("subdir") or ".")
        sha_part = f" @ `{r_sha}`" if r_sha else ""
        repo_line = f"- **Repository**: [`{r_slug}`]({r_url}){sha_part} (subdir: `{r_sub}`)"
    warnings = []
    if not files_scanned:
        warnings.append("No Rust files were scanned. Check the target and rerun.")
    if repo_meta and (repo_meta.get("truncated") or repo_meta.get("scope_warnings")):
        reason = " ".join(repo_meta.get("scope_warnings") or [])
        warnings.append("Partial audit. " + (reason or "Some repository files were skipped.") + " Scan the full checkout locally.")
    elif repo_meta is not None and "truncated" not in repo_meta:
        warnings.append("Repository coverage unknown. Run a new audit to verify scope.")
    if report.get("scope_warnings"):
        warnings.extend(f"Partial audit. {warning}" for warning in report["scope_warnings"])
    if report.get("parse_warnings"):
        warnings.append(f"Partial audit. Rust parsing warnings: {len(report['parse_warnings'])}. Check syntax and rerun.")
    suppressed = report.get("sol003_suppressed", 0)
    if suppressed:
        warnings.append(f"SOL-003 suppressed: {suppressed}. Release overflow checks can still panic. Review arithmetic.")
    files_inline = ", ".join(f"`{fn}`" for fn in files_scanned[:30])
    if len(files_scanned) > 30:
        files_inline += f" (+{len(files_scanned) - 30} more)"

    out = [
        "# SolGuard Security Audit Report",
        "",
        "## Executive Summary",
        "",
        *([repo_line] if repo_line else []),
        f"- **Target**: {target_label}",
        f"- **Files Scanned**: {files_inline}",
        f"- **Lines Scanned**: {lines_scanned}",
        *(["- **Status**: REVIEW"] if warnings else [
            f"- **Security Score**: **{score}/100**",
            f"- **Grade**: **{grade}**",
        ]),
        f"- **Total Findings**: {total_findings} "
        f"(CRITICAL: {counts.get('CRITICAL', 0)}, HIGH: {counts.get('HIGH', 0)}, "
        f"MEDIUM: {counts.get('MEDIUM', 0)}, LOW: {counts.get('LOW', 0)})",
        *(f"- **{message}**" for message in warnings),
        f"- **Engine**: {engine_desc}",
        "",
        "## Rule Summary Table",
        "",
        "| Rule ID | Rule Name | Severity | Status | Findings |",
        "| :--- | :--- | :--- | :--- | ---: |",
    ]

    for rule in active_rules:
        rid = rule["id"]
        hit_count = rule_counts.get(rid, 0)
        status = "FAIL" if hit_count > 0 else ("REVIEW" if warnings else "PASS")
        out.append(
            f"| `{_md_escape_cell(rid)}` | {_md_escape_cell(rule['name'])} | {_md_escape_cell(rule['severity'])} | {_md_escape_cell(status)} | {hit_count} |"
        )

    out.extend(["", "## Line-by-Line Remediation", ""])
    if not findings and warnings:
        out.append("No findings reported in the scanned scope. Review the warnings above.")
        return "\n".join(out)
    if not findings:
        out.append(
            f"All {len(active_rules)} deterministic Anchor security rules (`SOL-001`..`SOL-{len(active_rules):03d}`) "
            "passed with **0 findings** detected."
        )
        out.append("")
        return "\n".join(out)

    for idx, f in enumerate(findings, start=1):
        rid = f.get("rule_id", "SOL-000")
        title = f.get("title", "Security Finding")
        sev = f.get("severity", "MEDIUM")
        file_ref = f.get("file") or primary
        line_no = f.get("line", 1)
        root_cause = f.get("root_cause", "")
        fix = f.get("fix", "")
        snippet = (f.get("snippet") or "").strip()

        out.append(f"### {idx}. [{rid}] {title}")
        out.append("")
        out.append(f"- **Severity**: `{sev}`")
        out.append(f"- **Location**: `{file_ref}:{line_no}`")
        out.append(f"- **Root Cause**: {root_cause}")
        out.append(f"- **Remediation**: {fix}")
        if snippet:
            out.append("")
            out.extend(_md_code_fence(snippet, "rust"))
        patch_diff = ((f.get("patch") or {}).get("unified_diff") or "").strip()
        if patch_diff:
            out.append("")
            out.extend(_md_code_fence(patch_diff, "diff"))
        out.append("")

    return "\n".join(out)


def _load_benchmark_payload() -> Dict[str, Any]:
    """Load real measured external head-to-head + labeled benchmark JSON from disk."""
    out: Dict[str, Any] = {"ok": True, "external": None, "labeled": None}
    if EXT_BENCH_JSON.is_file():
        try:
            out["external"] = json.loads(EXT_BENCH_JSON.read_text(encoding="utf-8"))
        except Exception as exc:
            out["external_error"] = str(exc)
    if LABELED_BENCH_JSON.is_file():
        try:
            lb = json.loads(LABELED_BENCH_JSON.read_text(encoding="utf-8"))
            out["labeled"] = {
                "total_cases": lb.get("total_cases"),
                "slices": lb.get("slices"),
                "per_rule": lb.get("per_rule"),
            }
        except Exception as exc:
            out["labeled_error"] = str(exc)
    return out


def _load_real_world_payload() -> Dict[str, Any]:
    """Load measured 8-protocol real-world public repo audit summary from disk."""
    if not REAL_WORLD_JSON.is_file():
        return {"ok": False, "error": "real_world_audit_results.json not found"}
    try:
        raw = json.loads(REAL_WORLD_JSON.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    repos_compact = []
    for r in raw.get("repos") or []:
        repos_compact.append({
            "slug": r.get("slug"),
            "repo": r.get("repo"),
            "url": r.get("url"),
            "category": r.get("category"),
            "commit_short": r.get("commit_short"),
            "scanned_subdir": r.get("scanned_subdir"),
            "files_scanned": r.get("files_scanned"),
            "lines_scanned": r.get("lines_scanned"),
            "elapsed_ms": r.get("elapsed_ms"),
            "security_score": r.get("security_score"),
            "grade": r.get("grade"),
            "total_findings": r.get("total_findings"),
            "counts_by_severity": r.get("counts_by_severity"),
            "counts_by_rule": r.get("counts_by_rule"),
            "syn_ast": r.get("syn_ast"),
            "rust_ast_audit": r.get("rust_ast_audit"),
        })
    return {
        "ok": True,
        "generated_at": raw.get("generated_at"),
        "repos_audited": raw.get("repos_audited"),
        "total_files": raw.get("total_files"),
        "total_loc": raw.get("total_loc"),
        "total_findings": raw.get("total_findings"),
        "total_rust_findings": raw.get("total_rust_findings"),
        "total_elapsed_ms": raw.get("total_elapsed_ms"),
        "total_rust_audit_ms": raw.get("total_rust_audit_ms"),
        "total_syn_parse_ms": raw.get("total_syn_parse_ms"),
        "drift_full_programs_syn_stress": raw.get("drift_full_programs_syn_stress"),
        "drift_full_programs_rust_audit_stress": raw.get("drift_full_programs_rust_audit_stress"),
        "repos": repos_compact,
    }


SAMPLE_TOKEN2022_VULNERABLE = r"""use anchor_lang::prelude::*;
use anchor_spl::token_2022;

declare_id!("SoLGuardT2022Vu1n1111111111111111111111111");

#[program]
pub mod token2022_hook_vault {
    use super::*;

    pub fn mint_with_hook(ctx: Context<MintWithHook>, amount: u64, user_bump: u8) -> Result<()> {
        // Bug SOL-008: Unvalidated Token-2022 TransferHook & PermanentDelegate extension authority
        let _ext = "TransferHook";
        let _delegate = PermanentDelegate::default();
        let _hook = TransferHook::default();

        // Bug SOL-009: CPI signer propagation with caller-supplied bump and unchecked token_program
        let seeds = &[b"treasury".as_ref(), &[user_bump]];
        let signer_seeds = &[&seeds[..]];
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token_2022::MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.recipient.to_account_info(),
                authority: ctx.accounts.treasury.to_account_info(),
            },
            signer_seeds,
        );
        // Bug SOL-008: Token-2022 mint_to CPI with untyped token_program
        token_2022::mint_to(cpi_ctx, amount)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct MintWithHook<'info> {
    // Bug SOL-010: PDA seeds missing canonical bump constraint
    #[account(mut, seeds = [b"treasury"])]
    pub treasury: Account<'info, TreasuryState>,
    #[account(mut)]
    pub mint: Account<'info, Mint>,
    #[account(mut)]
    pub recipient: Account<'info, TokenAccount>,
    // Bug SOL-001 & SOL-007: Unchecked authority without Signer<'info>
    pub hook_authority: AccountInfo<'info>,
    // Bug SOL-004 & SOL-007: Untyped token_program instead of Program<'info, Token2022>
    pub token_program: UncheckedAccount<'info>,
}

#[account]
pub struct TreasuryState {
    pub authority: Pubkey,
    pub total_minted: u64,
    pub bump: u8,
}
"""

SAMPLE_TOKEN2022_MULTIFILE = [
    {
        "filename": "programs/t2022_vault/src/accounts.rs",
        "source": r"""use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct MintWithHook<'info> {
    #[account(mut, seeds = [b"treasury"])]
    pub treasury: Account<'info, TreasuryState>,
    #[account(mut)]
    pub mint: Account<'info, Mint>,
    #[account(mut)]
    pub recipient: Account<'info, TokenAccount>,
    pub hook_authority: AccountInfo<'info>,
    pub token_program: UncheckedAccount<'info>,
}

#[derive(Accounts)]
pub struct BackupPool<'info> {
    #[account(mut, seeds = [b"treasury"], bump)]
    pub backup_treasury: Account<'info, TreasuryState>,
    pub payer: Signer<'info>,
}

#[account]
pub struct TreasuryState {
    pub authority: Pubkey,
    pub total_minted: u64,
    pub bump: u8,
}
""",
    },
    {
        "filename": "programs/t2022_vault/src/instructions.rs",
        "source": r"""use anchor_lang::prelude::*;
use anchor_spl::token_2022;
use crate::accounts::*;

#[program]
pub mod t2022_vault {
    use super::*;

    pub fn mint_with_hook(ctx: Context<MintWithHook>, amount: u64, user_bump: u8) -> Result<()> {
        let _hook = TransferHook::default();
        let _delegate = PermanentDelegate::default();

        let treasury = &mut ctx.accounts.treasury;
        treasury.total_minted = treasury.total_minted + amount;

        let seeds = &[b"treasury".as_ref(), &[user_bump]];
        let signer_seeds = &[&seeds[..]];
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            token_2022::MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.recipient.to_account_info(),
                authority: ctx.accounts.treasury.to_account_info(),
            },
            signer_seeds,
        );
        token_2022::mint_to(cpi_ctx, amount)?;
        Ok(())
    }
}
""",
    },
]


class SolGuardHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class SolGuardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _finish_response(self, body: bytes) -> None:
        try:
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Navigating away can cancel in-flight audits or inspector requests.
            self.close_connection = True

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._finish_response(body)

    def _send_html(self, html: str, code=200):
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._finish_response(body)

    def _send_markdown(self, md: str, download_filename: str, code=200):
        body = md.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/markdown; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{download_filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._finish_response(body)

    def _send_bytes(self, data: bytes, content_type: str, download_filename: Optional[str] = None, code=200):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        if download_filename:
            self.send_header("Content-Disposition", f'attachment; filename="{download_filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._finish_response(data)

    def _send_vsix(self):
        data = _read_vsix()
        if data is not None:
            self._send_bytes(data, "application/vsix", download_filename=VSIX_PATH.name)
        elif VSIX_PATH.is_file():
            self._send_json({"ok": False, "error": "vsix_incompatible"}, 503)
        else:
            self._send_json({"ok": False, "error": "vsix_not_built"}, 404)

    def _validate_project_files(self, files):
        if not isinstance(files, list) or len(files) == 0:
            return None, (
                400,
                {
                    "ok": False,
                    "error": "files_required",
                    "detail": 'Expected non-empty "files" array of {"filename": str, "source": str}.',
                },
            )
        normalized = []
        names = set()
        for idx, item in enumerate(files):
            if not isinstance(item, dict):
                return None, (400, {"ok": False, "error": "invalid_file_entry", "index": idx})
            fn = item.get("filename")
            src = item.get("source")
            if not isinstance(fn, str) or not fn.strip() or not isinstance(src, str):
                return None, (
                    400,
                    {
                        "ok": False,
                        "error": "invalid_file_entry",
                        "index": idx,
                        "detail": "Each file must include non-empty string 'filename' and string 'source'.",
                    },
                )
            if fn.strip() in names:
                return None, (400, {"ok": False, "error": "duplicate_filename", "index": idx})
            names.add(fn.strip())
            normalized.append({"filename": fn.strip(), "source": src})
        if not any(item["source"].strip() for item in normalized):
            return None, (400, {"ok": False, "error": "source_required"})
        return normalized, None

    def _read_json_body(self):
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}, None
        try:
            ln = int(raw_len)
        except ValueError:
            return None, (400, {"ok": False, "error": "invalid_content_length"})
        if ln < 0:
            return None, (400, {"ok": False, "error": "invalid_content_length"})
        if ln > MAX_BODY_BYTES:
            return None, (413, {"ok": False, "error": "payload_too_large"})
        if ln == 0:
            return {}, None
        raw = self.rfile.read(ln)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, {"ok": False, "error": "invalid_json"})
        if not isinstance(parsed, dict):
            return None, (400, {"ok": False, "error": "expected_json_object"})
        return parsed, None

    def do_HEAD(self):
        p = urlparse(self.path).path
        if p in HTML_ROUTES and HTML_ROUTES[p].is_file():
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
        elif p in ("/api/health", "/api/rules", "/api/samples", "/api/benchmark", "/api/real-world-audits"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
        elif p == "/downloads/" + VSIX_PATH.name:
            self._send_vsix()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        p = urlparse(self.path).path
        if p in HTML_ROUTES and HTML_ROUTES[p].is_file():
            self._send_html(HTML_ROUTES[p].read_text(encoding="utf-8"))
        elif p == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif p == "/api/health":
            rust_bin = find_rust_engine_bin()
            gpu = _get_cached_gpu_health(force=False)
            # Distinguish a running Python server from a complete Demo Day image.
            assets = {
                "studio_available": HTML_ROUTES["/"].is_file(),
                "inspector_enabled": HTML_ROUTES["/inspector"].is_file(),
                "pitch_available": PITCH_PATH.is_file(),
                "benchmark_ready": EXT_BENCH_JSON.is_file() and LABELED_BENCH_JSON.is_file(),
                "real_world_audits_ready": REAL_WORLD_JSON.is_file(),
                "vsix_available": _read_vsix() is not None,
            }
            self._send_json({
                "ok": True,
                "service": "solguard-stvn",
                "version": STUDIO_VERSION,
                "cli_version": TOOL_VERSION,
                "rules_count": len(RULES_CATALOG),
                "rust_engine_available": rust_bin is not None,
                "rust_rules_count": 13 if rust_bin else 0,
                **assets,
                "release_ready": all(assets.values()) and rust_bin is not None,
                "gpu_triage": {
                    "ready": bool(gpu.get("ready")),
                    "status": gpu.get("status", "offline"),
                    "model": gpu.get("model"),
                    "gpu_name": (gpu.get("gpu") or {}).get("gpu_name"),
                    "cost_usd": 0.0,
                    "layer": "opt-in-local-gpu-ai-triage",
                },
            })
        elif p == "/api/rules":
            rust_rules: List[Dict[str, Any]] = []
            if find_rust_engine_bin():
                try:
                    rust_rules = get_rust_engine_rules()
                except Exception:
                    rust_rules = []
            self._send_json({
                "ok": True,
                "count": len(RULES_CATALOG),
                "rules": RULES_CATALOG,
                "rust_rules_count": len(rust_rules),
                "rust_rules": rust_rules,
            })
        elif p == "/api/samples":
            self._send_json({
                "vulnerable": SAMPLE_VULNERABLE_VAULT,
                "secure": SAMPLE_SECURE_VAULT,
                "token2022": SAMPLE_TOKEN2022_VULNERABLE,
                "multifile": SAMPLE_TOKEN2022_MULTIFILE,
                "presets": PRESETS,
                "github_presets": PRESET_GITHUB_REPOS,
            })
        elif p == "/api/benchmark":
            self._send_json(_load_benchmark_payload())
        elif p == "/api/real-world-audits":
            self._send_json(_load_real_world_payload())
        elif p == "/api/gpu-health":
            self._send_json(_public_gpu_response(_get_cached_gpu_health(force=True)))
        elif p == "/downloads/" + VSIX_PATH.name:
            self._send_vsix()
        elif p == "/api/tests":
            r = subprocess.run(
                [sys.executable, "-m", "unittest", "-v", "test_solguard.py"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self._send_json({"ok": r.returncode == 0, "output": (r.stderr or r.stdout or "").strip()})
        else:
            self._send_json({"error": "not_found"}, 404)

    def do_POST(self):
        p = urlparse(self.path).path
        allowed_posts = (
            "/api/audit",
            "/api/audit-project",
            "/api/audit-github",
            "/api/gpu-triage",
            "/api/export-markdown",
            "/api/inspect-rpc",
        )
        if p not in allowed_posts:
            self._send_json({"error": "not_found"}, 404)
            return

        body, err = self._read_json_body()
        if err is not None:
            code, payload = err
            self._send_json(payload, code)
            return

        if p == "/api/audit":
            src = body.get("source")
            if not isinstance(src, str) or not src.strip():
                self._send_json({"ok": False, "error": "source_required"}, 400)
                return
            fn = str(body.get("filename") or "lib.rs")
            engine = str(body.get("engine") or "python").strip().lower()
            t0 = time.perf_counter()
            if _wants_rust_engine(engine):
                try:
                    report = audit_source_with_rust_engine(src, fn)
                    engine_used = str(report.get("engine") or "solguard-ast-rust-syn-2.0")
                except Exception:
                    report = audit_anchor_source(src, fn)
                    engine_used = "python-stdlib-fallback"
            else:
                report = audit_anchor_source(src, fn)
                engine_used = "python-stdlib"
            files_map = {fn: src}
            if "account_graph" not in report:
                report["account_graph"] = _safe_extract_account_graph(files_map)
            _enrich_findings_with_patches(report, files_map, report.get("account_graph"))
            report["ok"] = True
            report["engine_used"] = engine_used
            report.setdefault("engine", engine_used)
            report["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            self._send_json(report)

        elif p == "/api/audit-project":
            normalized, ferr = self._validate_project_files(body.get("files"))
            if ferr is not None:
                code, payload = ferr
                self._send_json(payload, code)
                return
            engine = str(body.get("engine") or "python").strip().lower()
            t0 = time.perf_counter()
            if _wants_rust_engine(engine):
                try:
                    report = audit_with_rust_engine(normalized, fmt="json")
                    engine_used = str(report.get("engine") or "solguard-ast-rust-syn-2.0")
                except Exception:
                    report = audit_anchor_project(normalized)
                    engine_used = "python-stdlib-fallback"
            else:
                report = audit_anchor_project(normalized)
                engine_used = "python-stdlib"
            files_map = {item["filename"]: item["source"] for item in normalized}
            if "account_graph" not in report:
                report["account_graph"] = _safe_extract_account_graph(files_map)
            _enrich_findings_with_patches(report, files_map, report.get("account_graph"))
            report["ok"] = True
            report["files_count"] = len(report.get("files_scanned", []))
            report["engine_used"] = engine_used
            report.setdefault("engine", engine_used)
            report["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 2)
            self._send_json(report)

        elif p == "/api/audit-github":
            url = str(body.get("url") or "").strip()
            branch = str(body.get("branch") or "").strip()
            subdir = str(body.get("subdir") or "").strip()
            engine = str(body.get("engine") or "python").strip().lower()
            result = audit_github_repo(url, branch=branch, subdir=subdir, engine=engine)
            self._send_json(result, 200 if result.get("ok") else 400)

        elif p == "/api/gpu-triage":
            finding = body.get("finding")
            if not isinstance(finding, dict) or not finding.get("rule_id"):
                self._send_json(
                    {"ok": False, "error": "finding object with rule_id is required."},
                    400,
                )
                return
            source = str(body.get("source") or "")
            res = triage_finding(finding, source=source)
            self._send_json(_public_gpu_response(res), 200)

        elif p == "/api/export-markdown":
            engine = str(body.get("engine") or "python").strip().lower()
            if "report" in body:
                report = body["report"]
                if not _valid_export_report(report):
                    self._send_json({"ok": False, "error": "invalid_report"}, 400)
                    return
                slug = ((report.get("repo") or {}).get("name") or report.get("filename") or "solguard-project")
                dl_name = _safe_md_filename(str(slug))
            elif "files" in body:
                normalized, ferr = self._validate_project_files(body.get("files"))
                if ferr is not None:
                    code, payload = ferr
                    self._send_json(payload, code)
                    return
                if _wants_rust_engine(engine):
                    try:
                        report = audit_with_rust_engine(normalized, fmt="json")
                        report["engine_used"] = str(report.get("engine") or "solguard-ast-rust-syn-2.0")
                    except Exception:
                        report = audit_anchor_project(normalized)
                        report["engine_used"] = "python-stdlib-fallback"
                else:
                    report = audit_anchor_project(normalized)
                    report["engine_used"] = "python-stdlib"
                files_map = {item["filename"]: item["source"] for item in normalized}
                _enrich_findings_with_patches(report, files_map)
                dl_name = _safe_md_filename("solguard-project" if len(normalized) > 1 else normalized[0]["filename"])
            elif isinstance(body.get("source"), str) and body["source"].strip():
                src = body["source"]
                fn = str(body.get("filename") or "lib.rs").strip() or "lib.rs"
                if _wants_rust_engine(engine):
                    try:
                        report = audit_source_with_rust_engine(src, fn)
                        report["engine_used"] = str(report.get("engine") or "solguard-ast-rust-syn-2.0")
                    except Exception:
                        report = audit_anchor_source(src, fn)
                        report["engine_used"] = "python-stdlib-fallback"
                else:
                    report = audit_anchor_source(src, fn)
                    report["engine_used"] = "python-stdlib"
                _enrich_findings_with_patches(report, {fn: src})
                dl_name = _safe_md_filename(fn)
            else:
                self._send_json(
                    {
                        "ok": False,
                        "error": "source_or_files_required",
                        "detail": 'Provide either {"source": str, "filename": str} or {"files": [{"filename": str, "source": str}]}.',
                    },
                    400,
                )
                return
            self._send_markdown(format_markdown_report(report), dl_name)

        elif p == "/api/inspect-rpc":
            addr = str(body.get("address") or "").strip()
            net = str(body.get("network") or "mainnet").strip()
            try:
                result = inspect_solana_address(addr, net)
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 500)
                return
            self._send_json(result)


def main() -> None:
    # Support legacy `python3 server.py 9188` as well as `--host 0.0.0.0 --port 8080`
    if len(sys.argv) == 2 and sys.argv[1].isdigit():
        host = "127.0.0.1"
        port = int(sys.argv[1])
    else:
        parser = argparse.ArgumentParser(description="SolGuard Studio v2.0 Web Server")
        parser.add_argument("--host", default="127.0.0.1")
        parser.add_argument("--port", type=int, default=9188)
        args = parser.parse_args()
        host = args.host
        port = args.port

    srv = SolGuardHTTPServer((host, port), SolGuardHandler)
    print(f"SolGuard Studio v{STUDIO_VERSION} live at http://{host}:{srv.server_port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
