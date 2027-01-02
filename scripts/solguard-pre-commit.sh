#!/usr/bin/env bash
# SolGuard Studio v2.0 — Fast Git Pre-Commit Security Hook for Solana/Anchor Repos
# Scans staged .rs files (or explicit paths passed by pre-commit framework), prints
# deterministic Rust unified diff fix previews, and blocks commits on CRITICAL/HIGH issues.
# Supports SOLGUARD_ENGINE=auto|rust-syn|rust|python (default: auto -> compiled Rust syn 2.0 with Python fallback).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOLGUARD_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FAIL_ON="${SOLGUARD_FAIL_ON:-high}"
ENGINE="${SOLGUARD_ENGINE:-auto}"
export PATH="/opt/evo-arsenal/bin:${PATH}"

python3 - "$SOLGUARD_ROOT" "$FAIL_ON" "$ENGINE" "$@" <<'PY'
import atexit
import os
import pathlib
import subprocess
import sys
import tempfile

solguard_root = sys.argv[1]
fail_on = sys.argv[2].lower()
engine_pref = sys.argv[3].lower()
cwd = os.getcwd()
if sys.argv[4:]:
    files = [p for p in sys.argv[4:] if p.endswith(".rs")]
else:
    # Only the index represents what will be committed. Preserve the relative
    # Rust paths and Cargo profiles together, even with a partially staged file.
    staged = subprocess.check_output(
        ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", "--", "*.rs"]
    )
    files = [os.fsdecode(p) for p in staged.split(b"\0") if p]
    if files:
        snapshot = tempfile.TemporaryDirectory(prefix="solguard-index-")
        atexit.register(snapshot.cleanup)
        cwd = snapshot.name
        pathlib.Path(cwd, ".git").mkdir()
        manifests = subprocess.check_output(["git", "ls-files", "-z", "--", "Cargo.toml", "*/Cargo.toml"])
        subprocess.run(["git", "checkout-index", "--prefix=" + cwd + os.sep, "--stdin", "-z"],
                       input=staged + manifests, check=True)
        for name in manifests.split(b"\0"):
            if name and pathlib.Path(cwd, os.fsdecode(name)).is_symlink():
                sys.exit("SolGuard cannot verify a symlinked Cargo manifest.")
if not files:
    sys.exit(0)

sys.path.insert(0, solguard_root)
from auditor import audit_anchor_project
from patch_suggester import suggest_patch
from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin
from solguard_cli import review_warnings

SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
THRESH = {"none": 99, "critical": 4, "high": 3, "medium": 2}.get(fail_on, 3)

file_entries = []
sources = {}
for p in files:
    path = pathlib.Path(cwd, p)
    if path.is_symlink() or not path.is_file():
        sys.exit(f"SolGuard cannot verify missing or symlinked source: {p}")
    src = path.read_text(encoding="utf-8")
    file_entries.append({"filename": p, "source": src})
    sources[p] = src

report = None
engine_tag = "python"
if engine_pref in ("rust", "rust-syn", "auto"):
    if find_rust_engine_bin():
        try:
            report = audit_with_rust_engine(file_entries, fmt="json", timeout=30, source_root=cwd)
            engine_tag = "rust-syn"
        except Exception:
            if engine_pref in ("rust", "rust-syn"):
                raise
    elif engine_pref in ("rust", "rust-syn"):
        print(f"[SolGuard] Error: compiled solguard-ast binary not found for SOLGUARD_ENGINE={engine_pref}.", file=sys.stderr)
        sys.exit(2)

if report is None:
    report = audit_anchor_project(file_entries, source_root=cwd)
    engine_tag = "python"

findings = report.get("findings", [])
blocking = [f for f in findings if SEV_RANK.get(str(f.get("severity", "")).upper(), 0) >= THRESH]

warnings = review_warnings(report)
if not findings and not warnings:
    print(f"[SolGuard:{engine_tag}] PASS ({len(files)} Rust file(s), score {report.get('security_score', 100)}/100)")
    sys.exit(0)

print(f"[SolGuard:{engine_tag}] {len(findings)} finding(s) across {len(files)} staged file(s) (fail-on={fail_on})")
for warning in warnings:
    print(f"[SolGuard:{engine_tag}] {warning}")
for loc in report.get("sol003_suppressed_locations", []):
    print(f"  {loc['file']}:{loc['line']}")
for f in findings:
    rel = f.get("file", "lib.rs")
    line = f.get("line", 1)
    print(f"  [{f['severity']}] {f['rule_id']} {f['title']} ({rel}:{line})")
    src_text = sources.get(rel) or (sources[files[0]] if len(files) == 1 else "")
    patch = suggest_patch(src_text, f)
    if patch.get("unified_diff"):
        for dl in patch["unified_diff"].splitlines()[:10]:
            print(f"    {dl}")

if warnings and fail_on != "none":
    print(f"[SolGuard:{engine_tag}] Commit blocked: review required.")
    sys.exit(1)
if blocking:
    print(
        f"[SolGuard:{engine_tag}] Commit blocked: {len(blocking)} finding(s) >= {fail_on.upper()}. "
        "Apply the suggested fixes above or override with SOLGUARD_FAIL_ON=none."
    )
    sys.exit(1)

sys.exit(0)
PY
