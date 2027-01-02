#!/usr/bin/env python3
"""SolGuard Studio v2.0 — GitHub PR Inline Comment & Review Bot (Zero External Deps).

Converts SolGuard static audit results + deterministic Rust patch suggestions into:
  1. A concise Markdown PR summary review body (score, severity table, rule links).
  2. Line-anchored GitHub Pull Request inline review comments with one-click ```suggestion``` blocks.

Supports `--dry-run` (local verification without network/token) and `--post` (GitHub REST API).
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import apply_review_status, audit_anchor_project
from rust_ast import collect_project_sources
from patch_suggester import suggest_patch
from solguard_cli import CI_EXCLUDED_PREFIXES, review_warnings, scan_incomplete
from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin

SEV_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def parse_unified_diff_lines(diff_text: str, *, deletions: Optional[Set[str]] = None) -> Dict[str, Set[int]]:
    """Extract {repo_rel_path: set(added_or_modified_new_line_numbers)} from a unified git diff."""
    changed: Dict[str, Set[int]] = {}
    current_file = old_name = None
    old_left = new_left = line_no = 0
    saw_header = False
    for raw in diff_text.split("\n"):
        if raw.startswith("\\ No newline at end of file"):
            continue
        if old_left or new_left:
            if raw.startswith("+"):
                if current_file:
                    changed[current_file].add(line_no)
                new_left -= 1
                line_no += 1
            elif raw.startswith("-"):
                if deletions is not None and (old_name or current_file):
                    deletions.add(old_name or current_file)
                old_left -= 1
            elif raw.startswith(" "):
                old_left -= 1
                new_left -= 1
                line_no += 1
            else:
                raise ValueError("Incomplete diff hunk")
            if min(old_left, new_left) < 0:
                raise ValueError("Diff hunk length mismatch")
        elif raw.startswith("diff --git "):
            saw_header = True
            current_file = old_name = None
            # Git emits no ---/+++ lines for addition or deletion of an empty
            # file. Even an empty manifest changes which profile is nearest.
            manifest = re.fullmatch(r"diff --git a/((?:.*/)?Cargo\.toml) b/\1", raw)
            if manifest:
                changed.setdefault(manifest[1], set())
        elif raw.startswith("--- a/"):
            # A removed Rust module or manifest has /dev/null as its destination.
            old_name = raw[6:].split("\t", 1)[0]
            if old_name.endswith(".rs") or pathlib.PurePosixPath(old_name).name == "Cargo.toml":
                changed.setdefault(old_name, set())
        elif raw.startswith("+++ "):
            saw_header = True
            name = raw[4:].split("\t", 1)[0]
            if name == "/dev/null":
                current_file = None
            elif name.startswith("b/"):
                current_file = name[2:]
                changed.setdefault(current_file, set())
            else:
                raise ValueError("Expected a Git diff with unquoted b/ paths")
        elif raw.startswith("@@"):
            match = re.match(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
            if not match:
                raise ValueError("Malformed diff hunk")
            old_left = int(match[1] or 1)
            line_no = int(match[2])
            new_left = int(match[3] or 1)
            if new_left and not current_file:
                raise ValueError("Missing destination path in diff")
        elif raw.startswith("+") or (raw.startswith("-") and not raw.startswith("--- ")):
            raise ValueError("Unexpected change outside a diff hunk")
    if old_left or new_left or (diff_text.strip() and not saw_header):
        raise ValueError("Incomplete or unrecognized Git diff")
    return changed


def get_git_diff(base_ref: str = "HEAD~1", head_ref: str = "HEAD", cwd: Optional[str] = None) -> str:
    """An empty diff is valid. A failed comparison must stop the review."""
    return subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff",
         "--text", "--unified=0", "--no-renames", "--end-of-options", f"{base_ref}...{head_ref}",
         "--", "*.rs", "Cargo.toml", "*/Cargo.toml"],
        cwd=cwd, capture_output=True, text=True, timeout=15, check=True,
    ).stdout


def _normalize_rel(target_path: str, finding_file: str) -> str:
    clean = pathlib.Path(finding_file).as_posix()
    if not target_path:
        return clean
    target = pathlib.Path(target_path)
    try:
        relative = target.absolute().relative_to(pathlib.Path.cwd())
    except ValueError:
        return clean
    if target.is_file():
        return relative.as_posix()
    return (relative / clean).as_posix()


def _read_source_for_finding(target_path: str, finding_file: str) -> str:
    candidates = [finding_file]
    if target_path:
        if os.path.isfile(target_path):
            candidates.insert(0, target_path)
        elif os.path.isdir(target_path):
            candidates.insert(0, os.path.join(target_path, finding_file))
    for cand in candidates:
        if os.path.isfile(cand):
            try:
                return pathlib.Path(cand).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return ""


def _cargo_changed(changes: Optional[Dict[str, Set[int]]]) -> bool:
    return any(pathlib.PurePosixPath(name).name == "Cargo.toml" for name in changes or {})


def _git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], timeout=30)


def _review_head(required: bool) -> Optional[str]:
    """Allow a local preview outside Git or before the first commit."""
    if required:
        return _git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    ref = subprocess.run(["git", "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
                         capture_output=True, text=True, timeout=15)
    if ref.returncode == 0:
        return ref.stdout.strip()
    if ref.returncode == 1 or not (pathlib.Path.cwd() / ".git").exists():
        return None
    raise ValueError("Cannot resolve the checked out commit")


def _revision_files(revision: str, target: str, root: pathlib.Path, *, include_rust: bool = True):
    """Read regular blobs only, keeping workspace manifests above a nested target."""
    scope = pathlib.Path(os.path.abspath(target))
    if scope.resolve() != scope:
        raise ValueError("CI target must not contain symbolic links")
    relative = scope.relative_to(pathlib.Path.cwd())
    prefix = relative.parent if scope.is_file() else relative
    (root / ".git").mkdir()  # stop both engines at this repository boundary
    sources = {}
    for entry in _git("ls-tree", "-rz", revision).split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        if not (raw.endswith(b".rs") or raw.split(b"/")[-1] == b"Cargo.toml"):
            continue
        name = raw.decode("utf-8")
        path = pathlib.Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Invalid path in Git revision")
        if path.name != "Cargo.toml" and (
                not include_rust or not path.is_relative_to(relative) or name.startswith(CI_EXCLUDED_PREFIXES)):
            continue
        mode, kind, oid = meta.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError(f"Expected a regular Git file: {name}")
        data = _git("cat-file", "blob", oid.decode())
        if path.name == "Cargo.toml":
            dest = root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        else:
            sources[path.relative_to(prefix).as_posix()] = data.decode("utf-8")
    return sources, root / prefix


def _scan_snapshot(scan, files: Dict[str, str], source_root: pathlib.Path):
    # Both engines locate Cargo profiles by walking up from an existing source.
    for name, text in files.items():
        dest = source_root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return scan(files, source_root=str(source_root))


def _base_reports(base: str, target: str, sources: Dict[str, str], changes: Dict[str, Set[int]], scan):
    """Compare merge-base code and HEAD code under the merge-base profiles."""
    compare_rust = any(name.endswith(".rs") for name in changes)
    with tempfile.TemporaryDirectory(prefix="solguard-profile-") as tmp:
        original, root = _revision_files(base, target, pathlib.Path(tmp), include_rust=compare_rust)
        baseline = None
        if compare_rust:
            # A brand new crate has an empty baseline, not a failed scan.
            baseline = _scan_snapshot(scan, original, root) if original else {"findings": []}
            if original and scan_incomplete(baseline):
                raise ValueError("Incomplete Rust merge-base scan")
            # Match unchanged lines across insertions/deletions. File and rule
            # totals alone cannot distinguish a fixed issue from a new one.
            positions = {}
            for item in baseline["findings"] + baseline.get("sol003_suppressed_locations", []):
                name = item["file"]
                if name not in sources or original[name] == sources[name]:
                    continue
                if name not in positions:
                    matcher = difflib.SequenceMatcher(None, original[name].splitlines(),
                                                      sources[name].splitlines(), autojunk=False)
                    positions[name] = {a + offset + 1: b + offset + 1
                                       for a, b, size in matcher.get_matching_blocks()
                                       for offset in range(size)}
                item["line"] = positions[name].get(item["line"], 0)
        return (_scan_snapshot(scan, sources, root) if _cargo_changed(changes) else None), baseline


def build_pr_review_payload(
    report: Dict[str, Any],
    target_path: str = ".",
    changed_lines: Optional[Dict[str, Set[int]]] = None,
    fail_on: str = "high",
    max_inline_comments: int = 25,
    base_profile: Optional[Dict[str, Any]] = None,
    rust_base: Optional[Dict[str, Any]] = None,
    rust_deletions: bool = False,
    sources: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Build GitHub Pull Request Review API payload (summary body + inline comments)."""
    counts = report.get("counts", {})
    score = report.get("security_score", 100)
    grade = report.get("grade", "A+")
    findings = list(report.get("findings", []))
    threshold = {"none": 99, "critical": 4, "high": 3, "medium": 2}.get(fail_on.lower(), 3)
    scoped = []
    inline_comments: List[Dict[str, Any]] = []
    cargo_changed = _cargo_changed(changed_lines)
    source_cache = sources if sources is not None else {}
    for f in findings:
        raw_file = str(f.get("file") or report.get("filename") or "lib.rs")
        rel_path = _normalize_rel(target_path, raw_file)
        line_no = max(1, int(f.get("line") or 1))

        file_lines: Optional[Set[int]] = None
        if changed_lines is not None:
            file_lines = changed_lines.get(rel_path)
            if not file_lines:
                continue

        if raw_file not in source_cache:
            source_cache[raw_file] = _read_source_for_finding(target_path, raw_file)
        patch = suggest_patch(source_cache[raw_file], f)

        has_patch = bool(patch["patched_lines"])
        patch_start = int(patch["start_line"]) if has_patch else None
        patch_end = int(patch["end_line"]) if has_patch else None
        patch_is_single = has_patch and patch_start == patch_end
        patch_is_multi = (
            has_patch
            and patch_start is not None
            and patch_end is not None
            and patch_start < patch_end
            and (patch_end - patch_start) <= 10
        )
        patch_line = patch_start if patch_is_single else None
        patch_range: Set[int] = (
            set(range(patch_start, patch_end + 1))
            if (patch_is_multi and patch_start is not None and patch_end is not None)
            else ({patch_line} if patch_line is not None else set())
        )
        adjacent_patch_in_diff = (
            patch_line is not None
            and abs(patch_line - line_no) <= 3
            and (changed_lines is None or (file_lines is not None and patch_line in file_lines))
        )
        multi_patch_near = (
            patch_is_multi
            and patch_start is not None
            and patch_end is not None
            and (patch_start - 3) <= line_no <= (patch_end + 3)
        )
        multi_patch_all_in_diff = multi_patch_near and (
            changed_lines is None or (file_lines is not None and patch_range.issubset(file_lines))
        )
        multi_patch_any_in_diff = multi_patch_near and (
            file_lines is not None and bool(patch_range & file_lines)
        )
        if (
            changed_lines is not None
            and line_no not in file_lines
            and not adjacent_patch_in_diff
            and not multi_patch_any_in_diff
        ):
            continue

        scoped.append(f)
        if len(inline_comments) >= max_inline_comments:
            continue
        attack = patch["attack_path"]
        sev = str(f.get("severity", "MEDIUM")).upper()

        body_parts = [
            f"{SEV_EMOJI.get(sev, '⚪')} **[{sev}] `{f.get('rule_id')}` — {f.get('title')}**",
            "",
        ]
        if attack.get("target_label"):
            body_parts.append(f"**Vulnerable Target:** `{attack['target_label']}`")
        body_parts.extend(
            [
                f"**Missing Constraint:** `{attack['missing_constraint']}`",
                f"**Root Cause:** {f.get('root_cause', '')}",
                "",
                "<details><summary>Attack Path & Impact</summary>",
                "",
            ]
        )
        for i, step in enumerate(attack["exploit_steps"], 1):
            body_parts.append(f"{i}. {step}")
        body_parts.extend(
            [
                "",
                f"**Impact:** {attack['state_impact']}",
                "</details>",
                "",
                f"**Recommended Fix ({patch['confidence']} confidence):** {patch['summary']}",
            ]
        )
        comment_start_line: Optional[int] = None
        comment_line = line_no
        use_suggestion = False
        if patch_line is not None:
            if patch_line == line_no:
                use_suggestion = True
            elif adjacent_patch_in_diff:
                comment_line = patch_line
                use_suggestion = True
        elif multi_patch_all_in_diff and patch_start is not None and patch_end is not None:
            comment_start_line = patch_start
            comment_line = patch_end
            use_suggestion = True
        elif multi_patch_any_in_diff and file_lines is not None and line_no not in file_lines:
            comment_line = min(patch_range & file_lines)

        if use_suggestion:
            body_parts.extend(["", patch["github_suggestion"]])
        elif patch["unified_diff"]:
            body_parts.extend(["", "```diff", patch["unified_diff"], "```"])

        comment_obj: Dict[str, Any] = {
            "path": rel_path,
            "line": comment_line,
            "side": "RIGHT",
            "body": "\n".join(body_parts),
        }
        if comment_start_line is not None and comment_start_line < comment_line:
            comment_obj["start_line"] = comment_start_line
            comment_obj["start_side"] = "RIGHT"
        inline_comments.append(comment_obj)

    # Apply the same diff filter to severity decisions and suggestions. The
    # comment limit is purely presentational and must never hide a blocker.
    warnings = review_warnings(report)
    suppressed = report.get("sol003_suppressed", 0)
    locations = report.get("sol003_suppressed_locations", [])
    scoped_suppressed = suppressed
    missing_locations = changed_lines is not None and len(locations) != suppressed
    if changed_lines is not None and suppressed:
        scoped_suppressed = sum(
            loc["line"] in changed_lines.get(_normalize_rel(target_path, loc["file"]), set())
            for loc in locations
        )
    # Profile changes can expose HIGH findings or suppress them on unchanged lines.
    # Keep these out of inline comments, which GitHub permits only on the diff.
    profile_findings = []
    profile_suppressed = []
    unknown_profile = cargo_changed and (base_profile is None or scan_incomplete(base_profile))
    if unknown_profile:
        warnings.append("REVIEW — Cannot compare Cargo profiles. Run with --base-ref and complete sources.")
    elif cargo_changed and base_profile is not None:
        old = {(f["file"], f["line"]) for f in base_profile["findings"] if f["rule_id"] == "SOL-003"}
        hidden = {(f["file"], f["line"]) for f in base_profile.get("sol003_suppressed_locations", [])}
        profile_findings = [f for f in findings if f["rule_id"] == "SOL-003"
                            and (f["file"], f["line"]) not in old and f not in scoped]
        profile_suppressed = [loc for loc in locations if (loc["file"], loc["line"]) not in hidden]
    outside = [f for f in findings if f not in scoped and f not in profile_findings]
    rust_findings, rust_suppressed = [], []
    if rust_base is not None:
        def identity(f):
            return (f["file"], f["line"], f["rule_id"], f["severity"], f.get("title"))
        existing = {identity(f) for f in rust_base["findings"]}
        rust_findings = [f for f in outside if identity(f) not in existing]
        prior = {(loc["file"], loc["line"]) for loc in rust_base.get("sol003_suppressed_locations", [])}
        rust_suppressed = [loc for loc in locations if (loc["file"], loc["line"]) not in prior
                           and loc not in profile_suppressed
                           and loc["line"] not in (changed_lines or {}).get(_normalize_rel(target_path, loc["file"]), set())]
    unknown_rust = (rust_base is None and bool(outside or suppressed > scoped_suppressed)
                    and (rust_deletions or any(name.endswith(".rs") and not added
                                               for name, added in (changed_lines or {}).items())))
    if unknown_rust:
        warnings.append("REVIEW — Cannot assess Rust deletions without a merge base. Run with --base-ref.")
    changed_blocker = (bool(scoped_suppressed or profile_suppressed or rust_suppressed) and fail_on != "none") or any(
        SEV_RANK.get(str(f.get("severity", "")).upper(), 0) >= threshold for f in scoped + profile_findings + rust_findings
    )
    incomplete = scan_incomplete(report) or missing_locations or unknown_profile or unknown_rust
    has_blocking = changed_blocker or (incomplete and fail_on != "none")
    event = "REQUEST_CHANGES" if changed_blocker else "COMMENT"
    if has_blocking:
        status_badge = "❌ Action Required"
    elif warnings:
        status_badge = "⚠️ Review required"
    elif findings:
        status_badge = "⚠️ Advisories" if scoped or profile_findings or rust_findings else "No findings on changed lines"
    else:
        status_badge = "✅ Clean Pass"

    summary_lines = [
        f"## 🛡️ SolGuard Studio v2.0 — Anchor Security Review ({status_badge})",
        "",
        "- **Status:** REVIEW" if warnings else f"- **Security Score:** `{score}/100` (Grade **{grade}**)",
        f"- **Files Scanned:** `{len(report.get('files_scanned', []))}` | **LOC:** `{report.get('lines_scanned', 0)}`",
        (
            f"- **Full scan findings:** `{len(findings)}` "
            f"(🔴 CRITICAL: `{counts.get('CRITICAL', 0)}` | 🟠 HIGH: `{counts.get('HIGH', 0)}` | "
            f"🟡 MEDIUM: `{counts.get('MEDIUM', 0)}` | 🔵 LOW: `{counts.get('LOW', 0)}`)"
        ),
        "",
    ]

    summary_lines.extend(f"> {notice}" for notice in warnings)
    if changed_lines is not None:
        summary_lines.append(f"**Findings on changed lines:** {len(scoped)} · "
                             f"**Outside the diff:** {len(findings) - len(scoped)}")
        if suppressed:
            summary_lines.append("**Suppressed locations unavailable.**" if missing_locations else
                                 f"**Suppressed on changed lines:** {scoped_suppressed}")
        if cargo_changed and not unknown_profile:
            summary_lines.append(
                f"**Cargo profile comparison** · {len(profile_findings)} newly visible SOL-003 outside "
                f"the Rust diff · {len(profile_suppressed)} newly suppressed."
            )
            for loc in profile_suppressed[:30]:
                path = _normalize_rel(target_path, loc["file"])
                summary_lines.append(f"- SOL-003 suppressed at `{path}:{loc['line']}`")
    if rust_findings or rust_suppressed:
        summary_lines.append(f"**Rust comparison** · {len(rust_findings)} new findings outside the diff · "
                             f"{len(rust_suppressed)} newly suppressed outside the diff.")
        for loc in rust_suppressed[:30]:
            path = _normalize_rel(target_path, loc["file"])
            summary_lines.append(f"- SOL-003 suppressed at {path}:{loc['line']}")
    if scoped or profile_findings or rust_findings:
        summary_lines.extend(
            [
                "| Severity | Rule | Location | Issue |",
                "|---|---|---|---|",
            ]
        )
        for f in (rust_findings + profile_findings + scoped)[:30]:
            sev = str(f.get("severity", "MEDIUM")).upper()
            rel = _normalize_rel(target_path, str(f.get("file") or report.get("filename") or "lib.rs"))
            title = str(f.get("title", f.get("rule_id", ""))).replace("|", "\\|")
            summary_lines.append(
                f"| {SEV_EMOJI.get(sev, '⚪')} `{sev}` | `{f.get('rule_id')}` | `{rel}:{f.get('line', 1)}` | {title} |"
            )
    elif not warnings and not findings:
        summary_lines.append("Zero Anchor security vulnerabilities detected across scanned Rust files.")

    summary_lines.extend(
        [
            "",
            "<sub>Deterministic static analysis by <b>SolGuard Studio v2.0</b> · Zero external dependencies · Reproduce the CI scan with <code>python3 solguard_cli.py scan . --ci-scope --fix-preview</code></sub>",
        ]
    )

    return {
        "event": event,
        "body": "\n".join(summary_lines),
        "comments": inline_comments,
        "metadata": {
            "engine": str(report.get("engine") or report.get("engine_used") or "python-stdlib"),
            "security_score": None if warnings else score,
            "grade": "REVIEW" if warnings else grade,
            "rust_new_findings_outside_diff": len(rust_findings),
            "rust_new_suppressions_outside_diff": len(rust_suppressed),
            "total_findings": len(findings),
            "scoped_findings": len(scoped),
            "cargo_new_findings": len(profile_findings),
            "cargo_new_suppressions": len(profile_suppressed),
            "sol003_suppressed": suppressed,
            "scoped_sol003_suppressed": scoped_suppressed,
            "inline_comments_count": len(inline_comments),
            "has_blocking": has_blocking,
            "fail_on": fail_on,
        },
    }


def post_pr_review(
    payload: Dict[str, Any],
    repo: str,
    pr_number: int,
    token: str,
    commit_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Post a GitHub Pull Request review via REST API v3."""
    url = f"https://api.github.com/repos/{repo}/pulls/{pr_number}/reviews"
    api_body: Dict[str, Any] = {
        "event": payload["event"],
        "body": payload["body"],
        "comments": payload["comments"],
    }
    if commit_id:
        api_body["commit_id"] = commit_id
    req = urllib.request.Request(
        url,
        data=json.dumps(api_body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "SolGuard-PR-Bot/2.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _valid_review_report(report: Any) -> bool:
    """Do not publish a verdict from an error payload or inconsistent source locations."""
    if not isinstance(report, dict) or report.get("ok", True) is not True or report.get("error"):
        return False
    files = report.get("files_scanned")
    findings = report.get("findings")
    locations = report.get("sol003_suppressed_locations", [])
    suppressed = report.get("sol003_suppressed", 0)
    if (not isinstance(files, list) or not files or not isinstance(findings, list)
            or report.get("total_findings") != len(findings)
            or type(suppressed) is not int or suppressed < 0
            or not isinstance(locations, list) or (locations and len(locations) != suppressed)):
        return False
    if any(not isinstance(name, str) or not name or pathlib.Path(name).is_absolute()
           or ".." in pathlib.Path(name).parts for name in files):
        return False
    for field in ("scope_warnings", "parse_warnings"):
        warnings = report.get(field, [])
        if not isinstance(warnings, list) or not all(isinstance(w, str) for w in warnings):
            return False
    if "repo" in report and not isinstance(report["repo"], dict):
        return False
    counts = dict.fromkeys(SEV_RANK, 0)
    for item in findings + locations:
        if (not isinstance(item, dict) or item.get("file") not in files
                or type(item.get("line")) is not int or item["line"] < 1):
            return False
    for finding in findings:
        if not finding.get("rule_id") or finding.get("severity") not in tuple(counts):
            return False
        counts[finding["severity"]] += 1
    return report.get("counts") == counts


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard GitHub PR Inline Comment & Review Bot.")
    parser.add_argument("target", nargs="?", default=".", help="Path to Anchor file or directory to scan.")
    parser.add_argument("--report-json", default=None, help="Validate a prior report and rescan with its engine and file scope.")
    parser.add_argument("--diff-file", default=None, help="Unified git diff file to scope inline comments to changed lines.")
    parser.add_argument("--base-ref", default=None, help="Optional git base ref (e.g. origin/main) to auto-compute diff.")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "none"], default="high")
    parser.add_argument(
        "--engine",
        choices=["python", "rust", "rust-syn", "auto"],
        default=None,
        help="Static analyzer engine: 'python' (default), 'rust'/'rust-syn' (compiled syn 2.0 13 rules), or 'auto'.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Output GitHub Review JSON payload without posting.")
    parser.add_argument("--post", action="store_true", help="Post review to GitHub PR using GITHUB_TOKEN.")
    parser.add_argument("-o", "--output", default=None, help="Write JSON payload to file.")
    args = parser.parse_args(argv)

    if args.post and not args.dry_run and not (args.base_ref or args.diff_file):
        parser.error("--post requires --base-ref or --diff-file to scope the review")
    changed_lines = None
    base_profile = rust_base = None
    deletions: Set[str] = set()
    posting = args.post and not args.dry_run
    head = None
    try:
        previous = None
        if args.report_json:
            previous = json.loads(pathlib.Path(args.report_json).read_text(encoding="utf-8"))
            if not _valid_review_report(previous):
                raise ValueError("Invalid or incomplete SolGuard report")
        if not os.path.exists(args.target):
            raise ValueError(f"Target path not found: {args.target}")

        # A cached report selects the engine and scope, never the verdict.
        engine = args.engine
        if not engine and previous:
            label = previous.get("engine_used") or previous.get("engine") or "python"
            engine = "rust-syn" if "rust" in str(label).lower() else "python"
        use_rust = engine in ("rust", "rust-syn") or (engine == "auto" and find_rust_engine_bin() is not None)
        scan = audit_with_rust_engine if use_rust else audit_anchor_project

        # Pin both sides once. A local dry run may use a patch before the first commit.
        expected = os.environ.get("PR_HEAD_SHA") or (os.environ.get("GITHUB_SHA") if posting else None)
        if args.base_ref or args.diff_file or previous or posting:
            head = _review_head(required=bool(args.base_ref or posting or expected))
            if expected and expected != head:
                raise ValueError("PR head does not match the checked out HEAD")

        if args.diff_file:
            changed_lines = parse_unified_diff_lines(
                pathlib.Path(args.diff_file).read_text(encoding="utf-8"), deletions=deletions)
        if args.base_ref:
            base = _git("merge-base", "--", args.base_ref, head).decode().strip()
            authoritative = parse_unified_diff_lines(get_git_diff(base_ref=base, head_ref=head))
            if changed_lines is not None and changed_lines != authoritative:
                raise ValueError("Patch does not match the selected base and HEAD")
            changed_lines = authoritative

        warnings = []
        if head:
            with tempfile.TemporaryDirectory(prefix="solguard-head-") as tmp:
                sources, source_root = _revision_files(head, args.target, pathlib.Path(tmp))
                if not sources:
                    raise ValueError("No tracked Rust sources in the selected HEAD scope")
                report = _scan_snapshot(scan, sources, source_root)
        else:
            path = pathlib.Path(args.target).absolute()
            sources, warnings = collect_project_sources(args.target)
            report = scan(sources, source_root=str(path.parent if path.is_file() else path))
        if not args.base_ref and (args.diff_file or previous) and (head or pathlib.Path(".git").exists()):
            # Without a base the patch may describe staged or unstaged edits.
            # Before the first commit, check the worktree against the index.
            paths = ("--", "*.rs", "Cargo.toml", "*/Cargo.toml")
            dirty = (_git("status", "--porcelain", "-z", "--untracked-files=no", *paths) if head
                     else _git("diff", "--name-only", "-z", *paths))
            if dirty:
                warnings.append("Local Rust or Cargo edits make the review scope ambiguous. "
                                "Use --base-ref to compare committed revisions.")
        report.setdefault("engine", "solguard-ast-rust-syn-2.0" if use_rust else "python-stdlib")
        apply_review_status(report, warnings)
        if not _valid_review_report(report):
            raise ValueError("Invalid or incomplete SolGuard report")
        if previous and sorted(previous["files_scanned"]) != sorted(sources):
            raise ValueError("Report file set differs from the selected sources")
        if args.base_ref and changed_lines:
            base_profile, rust_base = _base_reports(base, args.target, sources, changed_lines, scan)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Error preparing PR review: {exc}", file=sys.stderr)
        return 2

    payload = build_pr_review_payload(
        report,
        target_path=args.target,
        sources=sources,
        changed_lines=changed_lines,
        base_profile=base_profile,
        rust_base=rust_base,
        rust_deletions=any(name.endswith(".rs") for name in deletions),
        fail_on=args.fail_on,
    )

    rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.output:
        pathlib.Path(args.output).write_text(rendered + "\n", encoding="utf-8")

    if posting:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        pr_raw = os.environ.get("PR_NUMBER", "").strip()
        if not (token and repo and pr_raw.isdigit()):
            print("Error: --post requires GITHUB_TOKEN, GITHUB_REPOSITORY, and numeric PR_NUMBER.", file=sys.stderr)
            return 2
        res = post_pr_review(payload, repo=repo, pr_number=int(pr_raw), token=token, commit_id=head)
        print(json.dumps({"posted": True, "review_id": res.get("id"), "html_url": res.get("html_url")}, indent=2))
    elif not args.output:
        print(rendered)

    return 1 if payload["metadata"]["has_blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
