#!/usr/bin/env python3
"""SolGuard CLI — Zero-dependency Solana Anchor Static Security Auditor (text/JSON/SARIF 2.1.0)."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
from typing import Any, Dict, List, Optional

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import audit_anchor_project
from gpu_triage import DEFAULT_GPU_TRIAGE_URL, triage_report
from patch_suggester import suggest_patches_for_report
from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin, get_rust_engine_rules

TOOL_NAME = "SolGuard"
TOOL_VERSION = "2.0.0"
TOOL_INFO_URI = "https://github.com/nhatdanhho9-wq/solguard-studio"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
FAIL_ON_THRESHOLDS = {"none": 99, "critical": 4, "high": 3, "medium": 2}
SARIF_LEVEL_MAP = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

RULES_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "SOL-001",
        "name": "MissingSignerVerification",
        "severity": "CRITICAL",
        "security_severity": "9.5",
        "short_description": "Missing Signer verification on authority/owner/admin/payer account.",
        "full_description": "An authority, admin, owner, signer, or payer field uses untyped AccountInfo or UncheckedAccount without Signer<'info> or #[account(signer)], allowing any caller to pass an arbitrary public key without signing.",
        "help": "Replace the field type with `Signer<'info>` or enforce `#[account(signer)]`.",
    },
    {
        "id": "SOL-002",
        "name": "MissingAccountOwnershipConstraint",
        "severity": "CRITICAL",
        "security_severity": "9.1",
        "short_description": "Mutable state Account<'info, T> lacks has_one, seeds, constraint, or init.",
        "full_description": "A mutable Anchor Account<'info, T> has no ownership or PDA derivation constraint binding it to an authorized signer, enabling unauthorized state mutation or account substitution.",
        "help": "Bind the mutable account with `has_one = authority`, canonical `seeds = [...], bump`, or an explicit `constraint = ...`.",
    },
    {
        "id": "SOL-003",
        "name": "UncheckedFinancialArithmetic",
        "severity": "HIGH",
        "security_severity": "8.2",
        "short_description": "Unchecked arithmetic on financial state variable (overflow/underflow).",
        "full_description": "Release SBF builds wrap integer overflow and underflow silently unless overflow-checks = true is enabled, allowing balance or reward wrap-around.",
        "help": "Use `.checked_add(...)` / `.checked_sub(...)` / `.checked_mul(...)` with `.ok_or(...)?` and enable `overflow-checks = true` in Cargo.toml.",
    },
    {
        "id": "SOL-004",
        "name": "ArbitraryCpiProgramSpoofing",
        "severity": "HIGH",
        "security_severity": "8.5",
        "short_description": "Arbitrary CPI via untyped program account or raw invoke() without CpiContext.",
        "full_description": "Passing an untyped UncheckedAccount/AccountInfo as a CPI program target or calling raw invoke()/invoke_signed() without Anchor typed Program<'info, T> allows attackers to substitute a malicious program ID.",
        "help": "Use typed `Program<'info, T>` (or `#[account(address = expected_program::ID)]`) with Anchor `CpiContext`.",
    },
    {
        "id": "SOL-005",
        "name": "NonCanonicalPdaDerivation",
        "severity": "HIGH",
        "security_severity": "7.8",
        "short_description": "Non-canonical PDA derivation using create_program_address.",
        "full_description": "Calling Pubkey::create_program_address without find_program_address accepts non-canonical bump seeds (< 255), enabling duplicate PDAs for the same logical entity.",
        "help": "Use Anchor `seeds = [...], bump` constraints or `Pubkey::find_program_address` and persist the canonical bump.",
    },
    {
        "id": "SOL-006",
        "name": "UnsafeManualAccountClosure",
        "severity": "MEDIUM",
        "security_severity": "6.5",
        "short_description": "Manual lamport zeroing without discriminator zeroing (account revival attack).",
        "full_description": "Draining lamports manually without erasing account data and writing CLOSED_ACCOUNT_DISCRIMINATOR allows an attacker to refund lamports in the same transaction and revive stale state.",
        "help": "Use Anchor's declarative `#[account(mut, close = destination)]` constraint instead of manual lamport zeroing.",
    },
    {
        "id": "SOL-007",
        "name": "UncheckedAccountMissingSafetyComment",
        "severity": "MEDIUM",
        "security_severity": "5.3",
        "short_description": "UncheckedAccount or AccountInfo missing `/// CHECK:` safety invariant.",
        "full_description": "Raw UncheckedAccount/AccountInfo bypasses Anchor owner and type checks without documenting or enforcing why the account is safe.",
        "help": "Prefer typed `Account<'info, T>`, `Signer<'info>`, or `Program<'info, P>`, or document and verify invariants with `/// CHECK:`.",
    },
    {
        "id": "SOL-008",
        "name": "Token2022UnsafeExtensionOrCpi",
        "severity": "HIGH",
        "security_severity": "8.0",
        "short_description": "Unvalidated Token-2022 TransferHook/PermanentDelegate or unvalidated token program CPI.",
        "full_description": "Token-2022 TransferHook or PermanentDelegate extensions without authority validation, or Token-2022 CPIs (mint_to/transfer_checked) without Program<'info, Token2022> or Interface<'info, TokenInterface>, expose holders to blocked transfers, asset seizure, or program spoofing.",
        "help": "Validate extension authorities with `require!`/`require_keys_eq!` and type token_program as `Program<'info, Token2022>` or `Interface<'info, TokenInterface>`.",
    },
    {
        "id": "SOL-009",
        "name": "UnsafeCpiSignerPropagation",
        "severity": "HIGH",
        "security_severity": "8.4",
        "short_description": "CpiContext::new_with_signer or invoke_signed with untrusted target program or user-controlled seeds.",
        "full_description": "Propagating PDA signer authority to an unchecked target program or deriving signer seeds from caller-supplied seed/bump parameters enables CPI authority spoofing.",
        "help": "Target a typed `Program<'info, T>` and derive signer seeds exclusively from canonical PDA constraints (`bump = state.bump`).",
    },
    {
        "id": "SOL-010",
        "name": "PdaMissingBumpOrSeedCollision",
        "severity": "HIGH",
        "security_severity": "7.6",
        "short_description": "PDA seeds missing canonical `bump` constraint or unscoped duplicate seed collision.",
        "full_description": "Declaring `seeds = [...]` without a `bump` constraint or reusing identical unscoped seeds across multiple accounts risks non-canonical PDA derivation and account collisions.",
        "help": "Include a unique namespace + authority key in `seeds = [...]` and enforce `bump = account.bump` on every PDA.",
    },
    {
        "id": "SOL-011",
        "name": "DuplicateMutableAccounts",
        "severity": "HIGH",
        "security_severity": "7.4",
        "short_description": "Two mutable accounts of the same type can alias without a key inequality.",
        "full_description": "Two mutable Account<'info, T> fields of the same custom type lack `key() != key()` (or require_keys_neq!). Passing one account twice lets the second write clobber the first, double-crediting or overwriting state.",
        "help": "Add `#[account(constraint = a.key() != b.key())]` or `require_keys_neq!(a.key(), b.key())`.",
    },
    {
        "id": "SOL-012",
        "name": "MissingInitializationGuard",
        "severity": "CRITICAL",
        "security_severity": "9.0",
        "short_description": "Manual Borsh rewrite of an untyped account without an initialization guard.",
        "full_description": "A handler try_from_slice-deserializes a raw AccountInfo and serializes it back without #[account(init)] or an is_initialized/discriminator check, so an existing account can be re-initialized and its authority overwritten.",
        "help": "Use `#[account(init, payer = authority, space = ...)]` or reject accounts that are already initialized before writing.",
    },
    {
        "id": "SOL-013",
        "name": "UnverifiedSysvarAccount",
        "severity": "HIGH",
        "security_severity": "7.2",
        "short_description": "Sysvar account is a raw AccountInfo without an address or ID check.",
        "full_description": "A field named like Rent, Clock, Instructions, or another sysvar is typed as AccountInfo/UncheckedAccount with no #[account(address = sysvar::...::ID)] and no runtime key comparison, so a caller can pass forged sysvar bytes.",
        "help": "Use `Sysvar<'info, Rent>` (or Clock, Instructions) or compare the account key to `sysvar::<name>::ID`.",
    },
]

RULES_BY_ID: Dict[str, Dict[str, Any]] = {r["id"]: r for r in RULES_CATALOG}


def ci_sources(target: str) -> Dict[str, str]:
    """Use the same tracked source set for SARIF and PR review, relative to the target."""
    root = pathlib.Path.cwd().resolve()
    scope = pathlib.Path(os.path.abspath(target))
    if not scope.is_relative_to(root) or scope.resolve() != scope:
        raise ValueError("CI target must be inside the checkout without symbolic links")
    base = scope.parent if scope.is_file() else scope
    paths = subprocess.check_output(["git", "ls-files", "-z", "--", "*.rs"])
    files = {}
    for name in paths.decode("utf-8").split("\0"):
        if not name or name.startswith(("benchmark/cases/", "benchmark_sandbox/", "outbox/")):
            continue
        path = root / name
        if not path.is_relative_to(scope):
            continue
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"Cannot scan missing or symlinked Rust source: {name}")
        files[path.relative_to(base).as_posix()] = path.read_text(encoding="utf-8")
    if not files:
        raise ValueError(f"No tracked Rust sources outside fixtures under {target}")
    return files


def scan_incomplete(report: Dict[str, Any]) -> bool:
    return bool(
        not report.get("files_scanned")
        or report.get("parse_warnings")
        or report.get("scope_warnings")
        or (report.get("repo") or {}).get("scope_warnings")
        or ("repo" in report and (report.get("repo") or {}).get("truncated") is not False)
    )


def review_warnings(report: Dict[str, Any]) -> List[str]:
    warnings = []
    suppressed = report.get("sol003_suppressed", 0)
    if suppressed:
        warnings.append(f"REVIEW — SOL-003 suppressed: {suppressed}. Release overflow-checks prevent "
                        "wraparound but arithmetic can still panic. Use checked arithmetic.")
    if report.get("scope_warnings"):
        warnings.extend(f"REVIEW — {warning}" for warning in report["scope_warnings"])
    elif scan_incomplete(report):
        warnings.append("REVIEW — Incomplete scan. Check file coverage and parse warnings.")
    return warnings


def _normalize_sarif_uri(target_path: str, finding_file: str) -> str:
    clean_file = finding_file.replace("\\", "/").lstrip("./")
    if not target_path:
        return clean_file or "lib.rs"
    if os.path.isfile(target_path):
        if not os.path.isabs(target_path):
            norm = os.path.normpath(target_path).replace("\\", "/")
            return norm[2:] if norm.startswith("./") else norm
        return clean_file or os.path.basename(target_path)
    if not os.path.isabs(target_path):
        norm_dir = os.path.normpath(target_path).replace("\\", "/")
        if norm_dir not in ("", "."):
            norm_dir = norm_dir[2:] if norm_dir.startswith("./") else norm_dir
            return f"{norm_dir.rstrip('/')}/{clean_file}" if clean_file else norm_dir
    return clean_file or "lib.rs"


def build_sarif(report: Dict[str, Any], target_path: str) -> Dict[str, Any]:
    warnings = review_warnings(report)
    active_rules = list(RULES_CATALOG)
    engine_tag = str(report.get("engine_used") or report.get("engine") or "").lower()
    finding_ids = {str(f.get("rule_id") or "") for f in report.get("findings", [])}
    known_ids = {r["id"] for r in active_rules}
    if ("rust" in engine_tag or any(rid not in known_ids for rid in finding_ids)) and find_rust_engine_bin():
        try:
            for rr in get_rust_engine_rules():
                rid = str(rr.get("id") or rr.get("rule_id") or "")
                if rid and rid not in known_ids:
                    active_rules.append({
                        "id": rid,
                        "name": str(rr.get("name") or rr.get("title") or rid),
                        "severity": str(rr.get("severity") or "HIGH").upper(),
                        "security_severity": "8.0",
                        "short_description": str(rr.get("short_description") or rr.get("description") or rr.get("title") or rid),
                        "full_description": str(rr.get("full_description") or rr.get("description") or rr.get("title") or rid),
                        "help": str(rr.get("help") or rr.get("remediation") or rr.get("fix") or "Review Anchor account constraints."),
                    })
                    known_ids.add(rid)
        except Exception:
            pass

    rule_index_map = {r["id"]: idx for idx, r in enumerate(active_rules)}
    sarif_rules: List[Dict[str, Any]] = []
    for rule in active_rules:
        sarif_rules.append({
            "id": rule["id"],
            "name": rule["name"],
            "shortDescription": {"text": rule["short_description"]},
            "fullDescription": {"text": rule["full_description"]},
            "help": {"text": rule["help"]},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(rule["severity"], "warning")},
            "properties": {
                "tags": ["security", "solana", "anchor"],
                "precision": "high",
                "security-severity": rule["security_severity"],
            },
        })

    sarif_results: List[Dict[str, Any]] = []
    for finding in report.get("findings", []):
        rule_id = str(finding.get("rule_id", "SOL-000"))
        sev = str(finding.get("severity", "MEDIUM")).upper()
        level = SARIF_LEVEL_MAP.get(sev, "warning")
        title = str(finding.get("title", rule_id))
        root_cause = str(finding.get("root_cause", ""))
        fix = str(finding.get("fix", ""))
        msg = f"{title}. {root_cause}".strip()
        if fix:
            msg = f"{msg} Recommended fix: {fix}"
        line_no = max(1, int(finding.get("line") or 1))
        uri = _normalize_sarif_uri(target_path, str(finding.get("file") or report.get("filename") or "lib.rs"))
        region: Dict[str, Any] = {"startLine": line_no}
        snippet = str(finding.get("snippet") or "").strip()
        if snippet:
            region["snippet"] = {"text": snippet}
        entry: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": region,
                    }
                }
            ],
            "properties": {
                "severity": sev,
                "fix": fix,
                **(
                    {
                        "unifiedDiff": finding["patch"].get("unified_diff", ""),
                        "attackPath": finding["patch"].get("attack_path", {}),
                    }
                    if isinstance(finding.get("patch"), dict)
                    else {}
                ),
            },
        }
        if rule_id in rule_index_map:
            entry["ruleIndex"] = rule_index_map[rule_id]
        sarif_results.append(entry)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
                "properties": {"sol003_suppressed": report.get("sol003_suppressed", 0)},
                "invocations": [{
                    "executionSuccessful": not scan_incomplete(report),
                    "toolExecutionNotifications": [
                        {"level": "warning", "message": {"text": msg}} for msg in warnings
                    ],
                }],
            }
        ],
    }


def format_text_report(report: Dict[str, Any], target_path: str) -> str:
    files = report.get("files_scanned", [])
    counts = report.get("counts", {})
    warnings = review_warnings(report)
    lines = [
        f"SolGuard Static Security Audit — {target_path}",
        f"Files scanned: {len(files)} | Lines scanned: {report.get('lines_scanned', 0)}",
        "Status: REVIEW" if warnings else
        f"Security Score: {report.get('security_score', 100)}/100 (Grade {report.get('grade', 'A+')})",
        (
            f"Findings: {report.get('total_findings', 0)} "
            f"(CRITICAL: {counts.get('CRITICAL', 0)}, HIGH: {counts.get('HIGH', 0)}, "
            f"MEDIUM: {counts.get('MEDIUM', 0)}, LOW: {counts.get('LOW', 0)})"
        ),
    ]
    lines.extend(warnings)
    for loc in report.get("sol003_suppressed_locations", []):
        lines.append(f"  {loc['file']}:{loc['line']}")
    if not files:
        lines.append("Note: No .rs files found under target path.")
        return "\n".join(lines)
    findings = report.get("findings", [])
    if not findings:
        if not warnings:
            lines.append("Status: PASS — 0 vulnerabilities detected.")
        return "\n".join(lines)
    lines.append("-" * 72)
    for f in findings:
        loc = f"{f.get('file', report.get('filename', 'lib.rs'))}:{f.get('line', 1)}"
        lines.append(f"[{f['severity']}] {f['rule_id']} {f['title']} ({loc})")
        if f.get("snippet"):
            lines.append(f"  Code : {f['snippet']}")
        if f.get("root_cause"):
            lines.append(f"  Cause: {f['root_cause']}")
        if f.get("fix"):
            lines.append(f"  Fix  : {f['fix']}")
        patch = f.get("patch")
        if isinstance(patch, dict):
            ap = patch.get("attack_path") or {}
            if ap.get("target_label"):
                lines.append(f"  Target: {ap['target_label']}")
            if ap.get("missing_constraint"):
                lines.append(f"  Gap  : {ap['missing_constraint']}")
            if patch.get("unified_diff"):
                lines.append("  Patch Preview:")
                for dl in patch["unified_diff"].splitlines():
                    lines.append(f"    {dl}")
    ai_triage = report.get("ai_triage")
    if isinstance(ai_triage, dict):
        lines.append("-" * 72)
        if ai_triage.get("ok"):
            lines.append(
                f"Opt-In Local GPU AI Triage ({ai_triage.get('model', 'local-gpu')} · $0 API cost · deterministic engine untouched):"
            )
            for item in ai_triage.get("results", []):
                lines.append(
                    f"  - [{item.get('rule_id')}] {item.get('triage_verdict')} "
                    f"(conf={item.get('confidence')}, {item.get('latency_ms')}ms): {item.get('risk_summary')}"
                )
        else:
            lines.append(
                f"Opt-In Local GPU AI Triage unavailable ({ai_triage.get('error', 'offline')}); deterministic audit complete."
            )
    return "\n".join(lines)


def format_rules_text() -> str:
    lines = [f"SolGuard Security Rules ({len(RULES_CATALOG)} rules)", "-" * 72]
    for r in RULES_CATALOG:
        lines.append(f"{r['id']}  [{r['severity']:<8}]  {r['short_description']}")
    return "\n".join(lines)


def should_fail(report: Dict[str, Any], fail_on: str) -> bool:
    threshold = FAIL_ON_THRESHOLDS.get(fail_on.lower(), 99)
    if threshold >= 99:
        return False
    if review_warnings(report):
        return True
    for f in report.get("findings", []):
        rank = SEVERITY_RANK.get(str(f.get("severity", "")).upper(), 0)
        if rank >= threshold:
            return True
    return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solguard",
        description="Zero-dependency deterministic Solana/Anchor static security auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a Rust file or Anchor project directory.")
    p_scan.add_argument("path", help="Path to a .rs file or directory containing Anchor programs.")
    p_scan.add_argument("--ci-scope", action="store_true",
                        help="Scan tracked Rust files under path, excluding benchmark fixtures and run artifacts.")
    p_scan.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "none"],
        default="none",
        help="Fail on this severity, incomplete scans or SOL-003 suppressions (default: none, report only).",
    )
    p_scan.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional file path to write output instead of stdout.",
    )
    p_scan.add_argument(
        "--engine",
        choices=["python", "rust", "rust-syn", "auto"],
        default="python",
        help="Static engine: pure Python stdlib (13 rules, default), compiled Rust syn 2.0 AST (13 rules: 'rust' or 'rust-syn'), or 'auto'.",
    )
    p_scan.add_argument(
        "--fix-preview",
        action="store_true",
        help="Attach deterministic unified Rust patch diffs and Attack-Path metadata to every finding.",
    )
    p_scan.add_argument(
        "--ai-triage",
        action="store_true",
        help="Opt-in local GPU AI triage layer ($0 API cost; deterministic findings remain untouched).",
    )
    p_scan.add_argument(
        "--ai-triage-max",
        type=int,
        default=3,
        help="Max findings sent to opt-in local GPU AI triage (1-5, default: 3).",
    )
    p_scan.add_argument(
        "--gpu-url",
        default=DEFAULT_GPU_TRIAGE_URL,
        help="Local GPU AI triage service URL (default: http://127.0.0.1:8100).",
    )

    p_rules = sub.add_parser("rules", help="List all SolGuard security rules (SOL-001..SOL-013).")
    p_rules.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    p_rules.add_argument(
        "--engine",
        choices=["python", "rust", "rust-syn", "auto"],
        default="python",
        help="Rule catalog engine: 'python' (13 rules, default), 'rust'/'rust-syn' (13 rules), or 'auto'.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        catalog = list(RULES_CATALOG)
        if args.engine in ("rust", "rust-syn") or (args.engine == "auto" and find_rust_engine_bin()):
            if find_rust_engine_bin():
                try:
                    known = {r["id"] for r in catalog}
                    for rr in get_rust_engine_rules():
                        rid = str(rr.get("id") or rr.get("rule_id") or "")
                        if rid and rid not in known:
                            catalog.append({
                                "id": rid,
                                "name": str(rr.get("name") or rr.get("title") or rid),
                                "severity": str(rr.get("severity") or "HIGH").upper(),
                                "security_severity": "8.0",
                                "short_description": str(rr.get("short_description") or rr.get("description") or rr.get("title") or rid),
                                "full_description": str(rr.get("full_description") or rr.get("description") or rr.get("title") or rid),
                                "help": str(rr.get("help") or rr.get("remediation") or rr.get("fix") or ""),
                            })
                            known.add(rid)
                except Exception:
                    pass
        if args.format == "json":
            print(json.dumps({"tool": TOOL_NAME, "version": TOOL_VERSION, "engine": args.engine, "rules": catalog}, indent=2))
        else:
            lines = [f"SolGuard Security Rules ({len(catalog)} rules)", "-" * 72]
            for r in catalog:
                lines.append(f"{r['id']}  [{r['severity']:<8}]  {r['short_description']}")
            print("\n".join(lines))
        return 0

    if args.command == "scan":
        target = args.path
        if not os.path.exists(target):
            print(f"Error: path does not exist: {target}", file=sys.stderr)
            return 2

        base_dir = (os.path.dirname(target) or ".") if os.path.isfile(target) else target
        try:
            sources = ci_sources(target) if args.ci_scope else target
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            print(f"Error selecting CI sources: {exc}", file=sys.stderr)
            return 2
        source_root = os.path.abspath(base_dir) if args.ci_scope else None
        use_rust = args.engine in ("rust", "rust-syn") or (args.engine == "auto" and find_rust_engine_bin() is not None)
        if use_rust:
            if not find_rust_engine_bin():
                print(f"Error: compiled `solguard-ast` binary not found for --engine {args.engine}.", file=sys.stderr)
                return 2
            report = audit_with_rust_engine(sources, fmt="json", source_root=source_root)
            report["engine_used"] = str(report.get("engine") or "solguard-ast-rust-syn-2.0")
            report.setdefault("engine", report["engine_used"])
        else:
            report = audit_anchor_project(sources, source_root=source_root)
            report["engine_used"] = "python-stdlib"
            report.setdefault("engine", report["engine_used"])
        files_map: Dict[str, str] = {}
        if os.path.isfile(target):
            try:
                files_map[os.path.basename(target)] = pathlib.Path(target).read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        if args.fix_preview:
            patches = suggest_patches_for_report(report, files_map=files_map, base_dir=base_dir)
            for finding, patch in zip(report.get("findings", []), patches):
                finding["patch"] = patch
            report["fix_preview_enabled"] = True
            report["patches_generated"] = len(patches)
        if args.ai_triage:
            for f in report.get("findings", []):
                rel = str(f.get("file") or report.get("filename") or "")
                if rel and rel not in files_map:
                    cand = target if os.path.isfile(target) else os.path.join(base_dir, rel)
                    if os.path.isfile(cand):
                        try:
                            files_map[rel] = pathlib.Path(cand).read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            pass
            report["ai_triage"] = triage_report(
                report,
                files_map=files_map,
                max_findings=args.ai_triage_max,
                base_url=args.gpu_url,
            )
        if args.format == "json":
            rendered = json.dumps(report, indent=2, ensure_ascii=False)
        elif args.format == "sarif":
            rendered = json.dumps(build_sarif(report, target), indent=2, ensure_ascii=False)
        else:
            rendered = format_text_report(report, target)

        if args.output:
            out_path = pathlib.Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)

        return 1 if should_fail(report, args.fail_on) else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
