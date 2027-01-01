#!/usr/bin/env python3
"""SolGuard Studio v2.0 — GitHub PR Inline Comment & Review Bot (Zero External Deps).

Converts SolGuard static audit results + deterministic Rust patch suggestions into:
  1. A concise Markdown PR summary review body (score, severity table, rule links).
  2. Line-anchored GitHub Pull Request inline review comments with one-click ```suggestion``` blocks.

Supports `--dry-run` (local verification without network/token) and `--post` (GitHub REST API).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import audit_anchor_project
from patch_suggester import suggest_patch
from rust_engine_bridge import audit_with_rust_engine, find_rust_engine_bin

SEV_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def parse_unified_diff_lines(diff_text: str) -> Dict[str, Set[int]]:
    """Extract {repo_rel_path: set(added_or_modified_new_line_numbers)} from a unified git diff."""
    changed: Dict[str, Set[int]] = {}
    current_file: Optional[str] = None
    cur_new_line = 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            current_file = raw[6:].strip()
            changed.setdefault(current_file, set())
        elif raw.startswith("+++ /dev/null"):
            current_file = None
        elif raw.startswith("@@ ") and current_file is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", raw)
            if m:
                cur_new_line = int(m.group(1))
        elif current_file is not None:
            if raw.startswith("+") and not raw.startswith("+++"):
                changed[current_file].add(cur_new_line)
                cur_new_line += 1
            elif raw.startswith("-") and not raw.startswith("---"):
                continue
            elif raw.startswith(" "):
                cur_new_line += 1
    return changed


def get_git_diff(base_ref: str = "HEAD~1", head_ref: str = "HEAD", cwd: Optional[str] = None) -> str:
    """Return unified diff between base_ref and head_ref (best-effort)."""
    try:
        proc = subprocess.run(
            ["git", "diff", "--unified=0", f"{base_ref}...{head_ref}"],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout
    except Exception:
        pass
    return ""


def _normalize_rel(target_path: str, finding_file: str) -> str:
    clean = finding_file.replace("\\", "/").lstrip("./")
    if target_path and os.path.isdir(target_path) and not os.path.isabs(target_path):
        prefix = os.path.normpath(target_path).replace("\\", "/").lstrip("./")
        if prefix and prefix != "." and not clean.startswith(prefix + "/"):
            return f"{prefix}/{clean}"
    if target_path and os.path.isfile(target_path) and not os.path.isabs(target_path):
        return os.path.normpath(target_path).replace("\\", "/").lstrip("./")
    return clean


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


def build_pr_review_payload(
    report: Dict[str, Any],
    target_path: str = ".",
    changed_lines: Optional[Dict[str, Set[int]]] = None,
    fail_on: str = "high",
    max_inline_comments: int = 25,
) -> Dict[str, Any]:
    """Build GitHub Pull Request Review API payload (summary body + inline comments)."""
    counts = report.get("counts", {})
    score = report.get("security_score", 100)
    grade = report.get("grade", "A+")
    findings = list(report.get("findings", []))
    threshold = {"none": 99, "critical": 4, "high": 3, "medium": 2}.get(fail_on.lower(), 3)
    has_blocking = any(SEV_RANK.get(str(f.get("severity", "")).upper(), 0) >= threshold for f in findings)

    event = "REQUEST_CHANGES" if has_blocking else "COMMENT"
    status_badge = "❌ Action Required" if has_blocking else ("⚠️ Advisories" if findings else "✅ Clean Pass")

    summary_lines = [
        f"## 🛡️ SolGuard Studio v2.0 — Anchor Security Review ({status_badge})",
        "",
        f"- **Security Score:** `{score}/100` (Grade **{grade}**)",
        f"- **Files Scanned:** `{len(report.get('files_scanned', []))}` | **LOC:** `{report.get('lines_scanned', 0)}`",
        (
            f"- **Findings:** `{len(findings)}` "
            f"(🔴 CRITICAL: `{counts.get('CRITICAL', 0)}` | 🟠 HIGH: `{counts.get('HIGH', 0)}` | "
            f"🟡 MEDIUM: `{counts.get('MEDIUM', 0)}` | 🔵 LOW: `{counts.get('LOW', 0)}`)"
        ),
        "",
    ]

    if findings:
        summary_lines.extend(
            [
                "| Severity | Rule | Location | Issue |",
                "|---|---|---|---|",
            ]
        )
        for f in findings[:30]:
            sev = str(f.get("severity", "MEDIUM")).upper()
            rel = _normalize_rel(target_path, str(f.get("file") or report.get("filename") or "lib.rs"))
            title = str(f.get("title", f.get("rule_id", ""))).replace("|", "\\|")
            summary_lines.append(
                f"| {SEV_EMOJI.get(sev, '⚪')} `{sev}` | `{f.get('rule_id')}` | `{rel}:{f.get('line', 1)}` | {title} |"
            )
    else:
        summary_lines.append("Zero Anchor security vulnerabilities detected across scanned Rust files.")

    summary_lines.extend(
        [
            "",
            "<sub>Deterministic static analysis by <b>SolGuard Studio v2.0</b> · Zero external dependencies · Reproduce locally: <code>python3 solguard_cli.py scan programs --fix-preview</code></sub>",
        ]
    )

    inline_comments: List[Dict[str, Any]] = []
    source_cache: Dict[str, str] = {}
    for f in findings:
        if len(inline_comments) >= max_inline_comments:
            break
        raw_file = str(f.get("file") or report.get("filename") or "lib.rs")
        rel_path = _normalize_rel(target_path, raw_file)
        line_no = max(1, int(f.get("line") or 1))

        file_lines: Optional[Set[int]] = None
        if changed_lines is not None:
            file_lines = changed_lines.get(rel_path) or changed_lines.get(raw_file)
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

    return {
        "event": event,
        "body": "\n".join(summary_lines),
        "comments": inline_comments,
        "metadata": {
            "engine": str(report.get("engine") or report.get("engine_used") or "python-stdlib"),
            "security_score": score,
            "grade": grade,
            "total_findings": len(findings),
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


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SolGuard GitHub PR Inline Comment & Review Bot.")
    parser.add_argument("target", nargs="?", default=".", help="Path to Anchor file or directory to scan.")
    parser.add_argument("--report-json", default=None, help="Existing SolGuard JSON report (skips scanning).")
    parser.add_argument("--diff-file", default=None, help="Unified git diff file to scope inline comments to changed lines.")
    parser.add_argument("--base-ref", default=None, help="Optional git base ref (e.g. origin/main) to auto-compute diff.")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "none"], default="high")
    parser.add_argument(
        "--engine",
        choices=["python", "rust", "rust-syn", "auto"],
        default="python",
        help="Static analyzer engine: 'python' (default), 'rust'/'rust-syn' (compiled syn 2.0 13 rules), or 'auto'.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Output GitHub Review JSON payload without posting.")
    parser.add_argument("--post", action="store_true", help="Post review to GitHub PR using GITHUB_TOKEN.")
    parser.add_argument("-o", "--output", default=None, help="Write JSON payload to file.")
    args = parser.parse_args(argv)

    if args.report_json:
        report = json.loads(pathlib.Path(args.report_json).read_text(encoding="utf-8"))
    else:
        if not os.path.exists(args.target):
            print(f"Error: target path not found: {args.target}", file=sys.stderr)
            return 2
        use_rust = args.engine in ("rust", "rust-syn") or (args.engine == "auto" and find_rust_engine_bin() is not None)
        if use_rust:
            if not find_rust_engine_bin():
                print("Error: compiled solguard-ast binary not found (pass --engine python).", file=sys.stderr)
                return 2
            report = audit_with_rust_engine(args.target, fmt="json")
            report.setdefault("engine", "solguard-ast-rust-syn-2.0")
        else:
            report = audit_anchor_project(args.target)
            report.setdefault("engine", "python-stdlib")

    changed_lines: Optional[Dict[str, Set[int]]] = None
    if args.diff_file:
        changed_lines = parse_unified_diff_lines(pathlib.Path(args.diff_file).read_text(encoding="utf-8", errors="replace"))
    elif args.base_ref:
        diff_txt = get_git_diff(base_ref=args.base_ref)
        if diff_txt.strip():
            changed_lines = parse_unified_diff_lines(diff_txt)

    payload = build_pr_review_payload(
        report,
        target_path=args.target,
        changed_lines=changed_lines,
        fail_on=args.fail_on,
    )

    rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.output:
        pathlib.Path(args.output).write_text(rendered + "\n", encoding="utf-8")

    if args.post and not args.dry_run:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        pr_raw = os.environ.get("PR_NUMBER", "").strip()
        commit_id = os.environ.get("GITHUB_SHA", "").strip() or None
        if not (token and repo and pr_raw.isdigit()):
            print("Error: --post requires GITHUB_TOKEN, GITHUB_REPOSITORY, and numeric PR_NUMBER.", file=sys.stderr)
            return 2
        res = post_pr_review(payload, repo=repo, pr_number=int(pr_raw), token=token, commit_id=commit_id)
        print(json.dumps({"posted": True, "review_id": res.get("id"), "html_url": res.get("html_url")}, indent=2))
    elif not args.output:
        print(rendered)

    return 1 if payload["metadata"]["has_blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
