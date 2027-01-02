#!/usr/bin/env python3
"""SolGuard Studio v2.0 — Live Public GitHub Solana/Anchor Repo Auditor.

Safely parses public GitHub repository URLs, performs a shallow single-branch clone
into an isolated temporary directory, runs deterministic SolGuard static analysis
(Python stdlib or compiled Rust `syn 2.0` AST binary), enriches findings with unified
Rust patch previews and Attack-Path metadata, and cleans up temporary files.
"""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from auditor import apply_review_status, audit_anchor_project
from patch_suggester import suggest_patch
from rust_ast import parse_source
from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,127}$")
_SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".anchor",
    "test-ledger",
}
_TEST_DIRS = {"tests", "test", "benches", "fuzz", "fixtures", "migrations"}

MAX_RS_FILES = 250
MAX_TOTAL_BYTES = 6 * 1024 * 1024  # 6 MiB source cap per live web audit
MAX_ENRICHED_FINDINGS = 40

PRESET_GITHUB_REPOS: List[Dict[str, str]] = [
    {
        "label": "Paxos Solana Programs",
        "url": "https://github.com/paxosglobal/solana-programs",
        "subdir": "programs",
        "note": "Regulated Token-2022 stablecoin (13 .rs files)",
    },
    {
        "label": "Midas Solana Vaults",
        "url": "https://github.com/midas-apps/contracts-solana",
        "subdir": "programs",
        "note": "RWA vault & yield contracts",
    },
    {
        "label": "Squads Protocol v4",
        "url": "https://github.com/Squads-Protocol/v4",
        "subdir": "programs",
        "note": "Multisig smart account protocol",
    },
    {
        "label": "Jito Restaking",
        "url": "https://github.com/jito-foundation/restaking",
        "subdir": "restaking_program",
        "note": "Solana restaking vaults & NCNs",
    },
]


def parse_github_repo_url(
    raw_url: str,
    branch: str = "",
    subdir: str = "",
) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """Validate and normalize a public GitHub repo URL (strictly https://github.com)."""
    text = (raw_url or "").strip()
    if not text:
        return None, "GitHub repository URL is required (e.g. https://github.com/paxosglobal/solana-programs)."
    if len(text) > 300:
        return None, "GitHub URL is too long."

    extracted_branch = (branch or "").strip()
    extracted_subdir = (subdir or "").strip().strip("/")

    # Support shorthand `owner/repo`
    if "://" not in text and not text.startswith("github.com/"):
        parts = [p for p in text.strip("/").split("/") if p]
        if len(parts) < 2:
            return None, "Expected https://github.com/<owner>/<repo> or <owner>/<repo>."
        owner, repo = parts[0], parts[1]
        rest = parts[2:]
    else:
        if text.startswith("github.com/"):
            text = "https://" + text
        try:
            parsed = urlparse(text)
        except ValueError:
            return None, "Invalid GitHub URL. Use https://github.com/<owner>/<repo>."
        if parsed.scheme != "https" or parsed.netloc.lower() not in ("github.com", "www.github.com"):
            return None, "Only public https://github.com/<owner>/<repo> URLs are permitted."
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) < 2:
            return None, "GitHub URL must include both owner and repository name."
        owner, repo = parts[0], parts[1]
        rest = parts[2:]

    if repo.endswith(".git"):
        repo = repo[:-4]

    if not _SAFE_SEGMENT_RE.match(owner) or not _SAFE_SEGMENT_RE.match(repo):
        return None, "Invalid GitHub owner or repository name."
    if owner in (".", "..") or repo in (".", ".."):
        return None, "Invalid GitHub owner or repository name."

    # Optional `/tree/<branch>/<subdir...>`
    if rest:
        if len(rest) < 2 or rest[0] != "tree":
            return None, "Use a repository URL or a /tree/<branch> URL to select the source to audit."
        if not extracted_branch:
            extracted_branch = rest[1]
        if not extracted_subdir and len(rest) > 2:
            extracted_subdir = "/".join(rest[2:])

    if extracted_branch:
        if (".." in extracted_branch or not _SAFE_BRANCH_RE.fullmatch(extracted_branch)
                or extracted_branch.endswith(".") or any(
                    not part or part.startswith(".") or part.endswith(".lock")
                    for part in extracted_branch.split("/"))):
            return None, "Invalid git branch/ref name."

    if extracted_subdir:
        sub_parts = [p for p in extracted_subdir.replace("\\", "/").split("/") if p]
        extracted_subdir = "/".join(sub_parts)
        try:
            if len(extracted_subdir.encode("utf-8")) >= 4096 or any(
                p in (".", "..") or p.startswith("-") or "\x00" in p
                or len(p.encode("utf-8")) > 255 for p in sub_parts
            ):
                return None, "Invalid subdirectory path."
        except UnicodeEncodeError:
            return None, "Invalid subdirectory path."

    clone_url = f"https://github.com/{owner}/{repo}.git"
    display_url = f"https://github.com/{owner}/{repo}"
    return {
        "owner": owner,
        "repo": repo,
        "slug": f"{owner}/{repo}",
        "clone_url": clone_url,
        "display_url": display_url,
        "branch": extracted_branch,
        "subdir": extracted_subdir,
    }, None


def _collect_rust_files(
    repo_root: pathlib.Path,
    subdir: str = "",
    include_tests: bool = False,
) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Collect Rust source files inside repo_root (optionally scoped to subdir)."""
    repo_real = repo_root.resolve()
    scan_root = (repo_real / subdir).resolve() if subdir else repo_real
    if scan_root != repo_real and repo_real not in scan_root.parents:
        raise ValueError("Subdirectory escapes repository root.")
    if not scan_root.exists():
        # Fallback to repo root if default `programs` doesn't exist
        if subdir == "programs":
            scan_root = repo_real
            subdir = ""
        else:
            raise FileNotFoundError(f"Subdirectory '{subdir}' not found in repository.")

    def _walk(skip_tests: bool) -> Tuple[List[Dict[str, str]], List[str], int]:
        files: List[Dict[str, str]] = []
        total_bytes = 0
        warnings: set[str] = set()

        def unreadable(_error: OSError) -> None:
            warnings.add("Some paths could not be read.")

        for dirpath, dirnames, filenames in os.walk(scan_root, onerror=unreadable, followlinks=False):
            kept_dirs: List[str] = []
            for d in sorted(dirnames):
                full_dir = pathlib.Path(dirpath) / d
                try:
                    is_link = full_dir.is_symlink()
                except OSError:
                    warnings.add("Some paths could not be read.")
                    continue
                # Match rust_ast.collect_project_sources: do not follow a directory
                # link. Check before test-dir and dot-dir filters so a link named
                # `tests` or `.vendor` cannot hide source outside the subdirectory.
                if is_link and d not in _SKIP_DIRS:
                    try:
                        rel = full_dir.relative_to(repo_real).as_posix()
                    except ValueError:
                        rel = d
                    warnings.add(f"{rel} — skipped directory symlink.")
                    continue
                if d in _SKIP_DIRS or d.startswith(".") or (skip_tests and d.lower() in _TEST_DIRS):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fn in sorted(filenames):
                full = pathlib.Path(dirpath) / fn
                if not fn.endswith(".rs"):
                    try:
                        dangling_dir = (
                            full.is_symlink() and not full.is_file() and "." not in fn and fn not in _SKIP_DIRS
                        )
                    except OSError:
                        dangling_dir = False
                    if dangling_dir:
                        try:
                            rel = full.relative_to(repo_real).as_posix()
                        except ValueError:
                            rel = fn
                        warnings.add(f"{rel} — skipped directory symlink.")
                    continue
                if skip_tests and (fn.endswith("_test.rs") or fn.endswith("_tests.rs")):
                    continue
                full = pathlib.Path(dirpath) / fn
                if full.is_symlink():
                    warnings.add("Rust symlinks were skipped.")
                    continue
                if len(files) >= MAX_RS_FILES:
                    warnings.add(f"Reached the {MAX_RS_FILES}-file limit.")
                    return files, sorted(warnings), total_bytes
                try:
                    size = full.stat().st_size
                    if size > 512 * 1024:
                        warnings.add("Skipped files larger than 512 KiB.")
                        continue
                    if total_bytes + size > MAX_TOTAL_BYTES:
                        warnings.add("The next file would exceed the 6 MiB limit.")
                        return files, sorted(warnings), total_bytes
                    src = full.read_text(encoding="utf-8")
                except (OSError, UnicodeError):
                    warnings.add("Some Rust files could not be read as UTF-8.")
                    continue
                rel = full.relative_to(repo_real).as_posix()
                files.append({"filename": rel, "source": src})
                total_bytes += size
        return files, sorted(warnings), total_bytes

    files, warnings, total_bytes = _walk(skip_tests=not include_tests)
    if not files and not include_tests and not warnings:
        files, warnings, total_bytes = _walk(skip_tests=False)

    meta = {
        "effective_subdir": subdir or ".",
        "files_collected": len(files),
        "bytes_collected": total_bytes,
        "truncated": bool(warnings),
        "scope_warnings": warnings,
    }
    return files, meta


def _attach_attack_path_targets(
    report: Dict[str, Any],
    source_map: Dict[str, str],
) -> None:
    """Attach concrete instruction/struct/field Attack-Path targets for Python findings."""
    findings = report.get("findings") or []
    needed_files: set[str] = set()
    for f in findings:
        ap = f.get("attack_path")
        if not isinstance(ap, dict):
            continue
        if ap.get("instruction") and (ap.get("accounts_struct") or ap.get("vulnerable_field")):
            continue
        fname = str(f.get("file") or "")
        if fname and fname in source_map:
            needed_files.add(fname)
    if not needed_files:
        return

    structs_by_file: Dict[str, List[Dict[str, Any]]] = {}
    ixs_by_file: Dict[str, List[Dict[str, Any]]] = {}
    ix_by_struct: Dict[str, str] = {}
    for fname in sorted(needed_files):
        parsed = parse_source(source_map[fname], fname)
        structs_by_file[fname] = parsed.get("accounts_structs") or []
        fn_list = parsed.get("functions") or []
        ixs_out: List[Dict[str, Any]] = []
        for fn in fn_list:
            ctx_struct = None
            for p in fn.get("params") or []:
                pty = str(p.get("ty") or "")
                ctx_m = re.search(
                    r"Context\s*<\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s*,\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*>",
                    pty,
                )
                if ctx_m:
                    ctx_struct = ctx_m.group(1)
                    break
            if ctx_struct and ctx_struct not in ix_by_struct and fn.get("name"):
                ix_by_struct[ctx_struct] = str(fn["name"])
            ixs_out.append({
                "name": fn.get("name", ""),
                "start_line": int(fn.get("start_line") or 0),
                "end_line": int(fn.get("end_line") or 0),
                "context_struct": ctx_struct,
            })
        ixs_by_file[fname] = ixs_out

    for f in findings:
        ap = f.get("attack_path")
        if not isinstance(ap, dict):
            continue
        if ap.get("instruction") and (ap.get("accounts_struct") or ap.get("vulnerable_field")):
            continue
        fname = str(f.get("file") or "")
        f_line = int(f.get("line") or 0)
        if not fname or f_line <= 0 or fname not in structs_by_file:
            continue

        matched_struct = None
        matched_field = None
        for st in structs_by_file[fname]:
            for fl in st.get("fields") or []:
                if int(fl.get("line") or 0) == f_line:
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

        for ix in ixs_by_file.get(fname, []):
            s_ln = ix["start_line"]
            e_ln = ix["end_line"]
            if s_ln > 0 and s_ln <= f_line <= max(e_ln, s_ln):
                if not ap.get("instruction") and ix["name"]:
                    ap["instruction"] = str(ix["name"])
                if not ap.get("accounts_struct") and ix["context_struct"]:
                    ap["accounts_struct"] = str(ix["context_struct"])
                break


def _enrich_report(
    report: Dict[str, Any],
    files: List[Dict[str, str]],
) -> Dict[str, Any]:
    """Attach unified Rust fix diffs, Attack-Path steps, and code snippets to findings."""
    source_map = {f["filename"]: f["source"] for f in files}
    findings = report.get("findings") or []
    enriched_count = 0
    for finding in findings:
        fname = str(finding.get("file") or "")
        src = source_map.get(fname, "")
        if not finding.get("patch") and enriched_count < MAX_ENRICHED_FINDINGS:
            patch = suggest_patch(src, finding)
            finding["patch"] = patch
            patch_ap = patch.get("attack_path") if isinstance(patch.get("attack_path"), dict) else {}
            if not isinstance(finding.get("attack_path"), dict):
                finding["attack_path"] = dict(patch_ap)
            else:
                ap = finding["attack_path"]
                if not ap.get("mitigation"):
                    ap["mitigation"] = patch_ap.get("mitigation") or finding.get("fix") or ""
                if not ap.get("state_impact"):
                    ap["state_impact"] = ap.get("impact") or patch_ap.get("state_impact") or ""
            enriched_count += 1
        elif finding.get("patch") and not finding.get("attack_path"):
            finding["attack_path"] = finding["patch"].get("attack_path")
    _attach_attack_path_targets(report, source_map)
    report["patches_generated"] = enriched_count
    return report


def _clone_error(diagnostic: str) -> str:
    """Translate Git's English diagnostics without exposing stderr to the browser."""
    detail = diagnostic.lower()
    if ("remote branch " in detail and "not found" in detail) or "couldn't find remote ref" in detail:
        return "Branch or tag not found. Check its spelling or clear Branch to use the default branch."
    if any(marker in detail for marker in (
        "repository not found", "authentication failed", "could not read username",
        "could not read password", "does not appear to be a git repository",
    )) or re.search(r"repository '[^'\n]+' not found|(?:http |returned error: )(?:401|404)\b", detail):
        return "Repository not found or private. SolGuard can only scan public GitHub repositories."
    if "rate limit" in detail or "returned error: 429" in detail:
        return "GitHub rate limit reached. Please try again later."
    return "Could not clone the repository from GitHub. Please try again later."


def audit_github_repo(
    raw_url: str,
    branch: str = "",
    subdir: str = "",
    engine: str = "python",
    include_tests: bool = False,
    clone_timeout: int = 45,
) -> Dict[str, Any]:
    """Clone a public GitHub repo shallowly and run deterministic SolGuard analysis."""
    parsed, err = parse_github_repo_url(raw_url, branch=branch, subdir=subdir)
    if err or not parsed:
        return {"ok": False, "error": err or "Invalid GitHub URL."}

    engine_choice = (engine or "python").strip().lower()
    if engine_choice == "rust":
        engine_choice = "rust-syn"
    if engine_choice not in ("python", "rust-syn", "auto"):
        engine_choice = "python"

    t_total = time.perf_counter()
    tmpdir = tempfile.mkdtemp(prefix="solguard_gh_")
    repo_dir = pathlib.Path(tmpdir) / "repo"
    try:
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_ASKPASS"] = ""
        env["LC_ALL"] = "C"

        cmd = ["git", "-c", "credential.helper=", "clone", "--depth", "1", "--single-branch"]
        if parsed["branch"]:
            cmd.extend(["--branch", parsed["branch"]])
        cmd.extend(["--", parsed["clone_url"], str(repo_dir)])

        t_clone = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=clone_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "error": f"Git clone timed out after {clone_timeout}s. Please try again later.",
            }
        except OSError:
            return {"ok": False, "error": "Git is unavailable on the Studio server. Please try again later."}
        clone_ms = round((time.perf_counter() - t_clone) * 1000, 1)

        if proc.returncode != 0:
            return {"ok": False, "error": _clone_error(proc.stderr or proc.stdout or "")}

        sha_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        commit_sha = sha_proc.stdout.strip() if sha_proc.returncode == 0 else ""

        branch_proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        resolved_branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else parsed["branch"]

        try:
            files, collect_meta = _collect_rust_files(
                repo_dir, subdir=parsed["subdir"], include_tests=include_tests
            )
        except (ValueError, FileNotFoundError) as exc:
            return {"ok": False, "error": str(exc)}
        except (OSError, RuntimeError):
            return {"ok": False, "error": "Could not read the selected subdirectory. Check its path."}

        if not files and collect_meta["truncated"]:
            return {"ok": False, "error": "No files audited. " + " ".join(collect_meta["scope_warnings"])}
        if not files:
            return {
                "ok": False,
                "error": f"No Rust (.rs) source files found in {parsed['display_url']} (subdir: {collect_meta['effective_subdir']}).",
            }

        t_scan = time.perf_counter()
        use_rust = engine_choice == "rust-syn" or (engine_choice == "auto" and find_rust_engine_bin() is not None)
        engine_used = "python-stdlib"
        if use_rust and find_rust_engine_bin():
            try:
                report = audit_with_rust_engine(files, fmt="json", timeout=45, source_root=str(repo_dir))
                engine_used = str(report.get("engine") or "solguard-ast-rust-syn-2.0")
            except Exception:
                report = audit_anchor_project(files, source_root=str(repo_dir))
                engine_used = "python-stdlib-fallback"
        else:
            report = audit_anchor_project(files, source_root=str(repo_dir))
            engine_used = "python-stdlib"

        report = _enrich_report(report, files)
        scan_ms = round((time.perf_counter() - t_scan) * 1000, 1)
        total_ms = round((time.perf_counter() - t_total) * 1000, 1)

        # Attach limited file snippets for optional GPU triage on top findings
        finding_files = {str(f.get("file") or "") for f in (report.get("findings") or [])[:20]}
        file_sources = {
            f["filename"]: f["source"]
            for f in files
            if f["filename"] in finding_files and len(f["source"]) <= 64000
        }

        report.update({
            "ok": True,
            "repo": {
                "owner": parsed["owner"],
                "name": parsed["repo"],
                "slug": parsed["slug"],
                "url": parsed["display_url"],
                "branch": resolved_branch,
                "commit_sha": commit_sha,
                "commit_short": commit_sha[:12] if commit_sha else "",
                "subdir": collect_meta["effective_subdir"],
                "truncated": collect_meta["truncated"],
                "scope_warnings": collect_meta["scope_warnings"],
            },
            "engine": engine_used,
            "engine_used": engine_used,
            "files_count": len(files),
            "timing": {
                "clone_ms": clone_ms,
                "scan_ms": scan_ms,
                "total_ms": total_ms,
            },
            "file_sources": file_sources,
        })
        apply_review_status(report)
        return report
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
