"""CI, report and diff scope regressions using real Git and both scanners."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

from auditor import audit_anchor_project
from github_auditor import audit_github_repo
from pr_comment_bot import build_pr_review_payload, parse_unified_diff_lines
from rust_engine_bridge import find_rust_engine_bin
from server import format_markdown_report

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs"
CLI = [sys.executable, str(ROOT / "solguard_cli.py"), "scan"]
BOT = [sys.executable, str(ROOT / "pr_comment_bot.py")]


class TestCIReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.run_cmd("git", "init", "-q")
        self.source = self.repo / "programs/vault/src/lib.rs"
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(FIXTURE.read_bytes())

    def run_cmd(self, *cmd, rc=0, env=None):
        p = subprocess.run(cmd, cwd=self.repo, capture_output=True, text=True,
                           env=env, timeout=30)
        self.assertEqual(p.returncode, rc, f"{cmd}: {p.stdout} {p.stderr}")
        return p.stdout

    def enable_checks(self):
        (self.repo / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["programs/*"]\n[profile.release]\noverflow-checks = true\n')
        (self.source.parents[1] / "Cargo.toml").write_text(
            '[package]\nname = "vault"\nversion = "0.1.0"\n[profile.release]\noverflow-checks = false\n')

    def commit(self, *files):
        self.run_cmd("git", "add", *files)
        self.run_cmd("git", "-c", "user.name=Tests", "-c", "user.email=test@example.org", "commit", "-qm", "test")
        return self.run_cmd("git", "rev-parse", "HEAD").strip()

    def test_github_clone_with_conflicting_member_and_export(self):
        self.enable_checks()
        sha = self.commit("programs", "Cargo.toml")
        # Redirect only the test URL to a real local Git clone. No network required.
        env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{self.repo.as_uri()}.insteadOf",
               "GIT_CONFIG_VALUE_0": "https://github.com/example/vault.git", "GIT_ALLOW_PROTOCOL": "file"}
        with patch.dict(os.environ, env):
            for engine in ("python", "rust-syn"):
                report = audit_github_repo("example/vault", subdir="programs", engine=engine)
                self.assertTrue(report["ok"], report)
                self.assertIn(engine, report["engine_used"])
                self.assertEqual(report["repo"]["commit_sha"], sha)
                self.assertEqual(report["sol003_suppressed"], 1)
                self.assertEqual(report["findings"], [])
                md = format_markdown_report(report)
                self.assertIn("SOL-003 suppressed: 1", md)
                self.assertIn("panic", md)
                self.assertNotIn("PASS", md)

    def test_suppressed_count_location_and_review_gate(self):
        self.enable_checks()
        for scanner in (CLI + ["programs", "--engine", "python"], CLI + ["programs", "--engine", "rust-syn"],
                        [find_rust_engine_bin(), "scan", "programs"]):
            with self.subTest(scanner=scanner):
                report = json.loads(self.run_cmd(*scanner, "--format", "json"))
                self.assertEqual(report["sol003_suppressed"], 1)
                self.assertEqual(report["sol003_suppressed_locations"], [{"file": "vault/src/lib.rs", "line": 6}])
                self.assertEqual(report["findings"], [])
                text = self.run_cmd(*scanner, "--format", "text", "--fail-on", "high", rc=1)
                self.assertNotIn("PASS", text)
                self.assertIn("SOL-003 suppressed: 1", text)
                self.assertIn("panic", text)
                self.assertIn("vault/src/lib.rs:6", text)
                run = json.loads(self.run_cmd(*scanner, "--format", "sarif"))["runs"][0]
                self.assertEqual(run["properties"]["sol003_suppressed"], 1)
                self.assertIn("panic", run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"])

    def test_pr_suppressed_and_truncated_are_never_clean(self):
        self.enable_checks()
        report = audit_anchor_project(self.repo)
        for lines, blocking in (({1}, False), ({6}, True)):
            payload = build_pr_review_payload(report, changed_lines={"programs/vault/src/lib.rs": lines})
            self.assertIn("SOL-003 suppressed: 1", payload["body"])
            self.assertNotIn("Clean Pass", payload["body"])
            self.assertEqual(payload["metadata"]["has_blocking"], blocking)
        report = dict(report, sol003_suppressed=0, repo={"truncated": True})
        payload = build_pr_review_payload(report, changed_lines={})
        self.assertNotIn("Clean Pass", payload["body"])
        self.assertTrue(payload["metadata"]["has_blocking"])

    def test_old_high_does_not_block_even_on_same_file(self):
        report = audit_anchor_project(self.repo)
        for changes in ({}, {"programs/vault/src/lib.rs": {1}}, {"other.rs": {6}}):
            review = build_pr_review_payload(report, changed_lines=changes)
            self.assertEqual(review["event"], "COMMENT")
            self.assertFalse(review["metadata"]["has_blocking"])
            self.assertEqual(review["comments"], [])
            self.assertNotIn("Clean Pass", review["body"])
        # Capping comments must never cap severity evaluation.
        review = build_pr_review_payload(report, changed_lines={"programs/vault/src/lib.rs": {6}},
                                         max_inline_comments=0)
        self.assertEqual(review["event"], "REQUEST_CHANGES")
        self.assertEqual(review["comments"], [])

    def test_git_empty_invalid_and_malformed_diff(self):
        self.commit("programs")
        payload = json.loads(self.run_cmd(*BOT, "programs", "--base-ref", "HEAD", "--dry-run"))
        self.assertEqual(payload["event"], "COMMENT")
        self.run_cmd(*BOT, "programs", "--base-ref", "bad-ref", "--dry-run", rc=2)
        (self.repo / "bad.patch").write_text("broken diff\n")
        self.run_cmd(*BOT, "programs", "--diff-file", "bad.patch", "--dry-run", rc=2)
        self.assertEqual(parse_unified_diff_lines(
            "--- a/lib.rs\n+++ b/lib.rs\n@@ -0,0 +1,2 @@\n+++ b/looks_like_header.rs\n+fn x() {}\n"),
            {"lib.rs": {1, 2}})

    def test_pr_rejects_invalid_reports_and_incomplete_locations(self):
        self.enable_checks()
        report = audit_anchor_project(self.repo)
        for change in ({"ok": False}, {"findings": None}, {"total_findings": 2},
                       {"sol003_suppressed": -1}, {"sol003_suppressed_locations": [{"line": 0}]}):
            (self.repo / "audit.json").write_text(json.dumps(dict(report, **change)))
            self.run_cmd(*BOT, "--report-json", "audit.json", "--dry-run", rc=2)
        report.pop("sol003_suppressed_locations")
        review = build_pr_review_payload(report, changed_lines={})
        self.assertEqual(review["event"], "COMMENT")
        self.assertTrue(review["metadata"]["has_blocking"])
        self.assertIn("locations unavailable", review["body"])

    def save_reports(self):
        for engine in ("python", "rust-syn"):
            self.run_cmd(*CLI, "programs", "--ci-scope", "--engine", engine,
                         "--format", "json", "--fix-preview", "-o", engine + ".json")

    def test_stale_clean_report_cannot_hide_changed_source_at_same_path(self):
        safe = FIXTURE.read_text().replace("-= amount", "= amount")
        self.source.write_text(safe)
        base = self.commit("programs")
        self.save_reports()
        self.source.write_bytes(FIXTURE.read_bytes())
        head = self.commit("programs")
        (self.repo / "diff").write_text(self.run_cmd("git", "diff", "-U0", base, head))
        for engine in ("python", "rust-syn"):
            for flags in (["--base-ref", base], ["--diff-file", "diff"],
                          ["--base-ref", base, "--diff-file", "diff"]):
                with self.subTest(engine=engine, flags=flags):
                    review = json.loads(self.run_cmd(*BOT, "programs", "--report-json", engine + ".json",
                                                     "--dry-run", *flags, rc=1))
                    self.assertEqual(review["event"], "REQUEST_CHANGES")
                    self.assertIn(engine, review["metadata"]["engine"])
                    self.assertIn("SOL-003", review["comments"][0]["body"])
                    self.assertNotIn("Clean Pass", review["body"])
        # Local edits after checkout must not change the commit or its suggested fix.
        self.source.write_text(safe)
        review = json.loads(self.run_cmd(*BOT, "programs", "--base-ref", base, "--dry-run", rc=1))
        self.assertIn("checked_sub", review["comments"][0]["body"])

    def test_stale_report_cannot_hide_workspace_profile_change(self):
        self.enable_checks()
        base = self.commit("programs", "Cargo.toml")
        self.save_reports()
        manifest = self.repo / "Cargo.toml"
        original = manifest.read_text()
        manifest.write_text(original.replace("true", "false"))
        self.commit("Cargo.toml")
        manifest.write_text(original)
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                review = json.loads(self.run_cmd(*BOT, "programs", "--report-json", engine + ".json",
                                                 "--base-ref", base, "--dry-run", rc=1))
                self.assertEqual(review["event"], "REQUEST_CHANGES")
                self.assertEqual(review["metadata"]["cargo_new_findings"], 1)
                self.assertEqual(review["metadata"]["sol003_suppressed"], 0)
                self.assertEqual(review["comments"], [])
                self.assertIn("SOL-003", review["body"])

    def test_report_with_empty_diff_still_scans_head_and_checks_pr_identity(self):
        self.source.write_text("fn clean() {}\n")
        base = self.commit("programs")
        self.save_reports()
        self.source.write_text("fn broken(\n")
        self.commit("programs")
        args = [*BOT, "programs", "--report-json", "python.json", "--base-ref", "HEAD", "--dry-run"]
        review = json.loads(self.run_cmd(*args, rc=1))
        self.assertIsNone(review["metadata"]["security_score"])
        self.assertIn("REVIEW", review["body"])
        self.assertEqual(self.run_cmd(*args, env=dict(os.environ, PR_HEAD_SHA=base), rc=2), "")

    def test_patch_only_cannot_pass_dirty_sources_as_a_clean_head(self):
        self.source.write_text("fn clean() {}\n")
        self.commit("programs")
        self.save_reports()
        self.source.write_bytes(FIXTURE.read_bytes())
        (self.repo / "diff").write_text(self.run_cmd("git", "diff", "-U0"))
        for staged in (False, True):
            if staged:
                self.run_cmd("git", "add", "programs")
            review = json.loads(self.run_cmd(*BOT, "programs", "--report-json", "python.json",
                                             "--diff-file", "diff", "--dry-run", rc=1))
            self.assertIn("REVIEW", review["body"])
            self.assertIsNone(review["metadata"]["security_score"])
            self.assertNotIn("Clean Pass", review["body"])

    def test_stale_report_with_different_files_is_rejected_even_without_a_base(self):
        self.commit("programs")
        self.save_reports()
        self.source.with_name("other.rs").write_text("fn other() {}\n")
        self.commit("programs")
        (self.repo / "diff").write_text(self.run_cmd("git", "diff", "-U0", "HEAD~1", "HEAD"))
        self.assertEqual(self.run_cmd(*BOT, "programs", "--report-json", "python.json",
                                      "--diff-file", "diff", "--dry-run", rc=2), "")

    def test_initial_staged_patch_cannot_use_a_clean_unstaged_copy(self):
        self.run_cmd("git", "add", "programs")
        (self.repo / "diff").write_text(self.run_cmd("git", "diff", "--cached", "-U0"))
        self.source.write_text("fn clean() {}\n")
        self.save_reports()
        review = json.loads(self.run_cmd(*BOT, "programs", "--report-json", "python.json",
                                         "--diff-file", "diff", "--dry-run", rc=1))
        self.assertIn("REVIEW", review["body"])
        self.assertIsNone(review["metadata"]["security_score"])

    def test_ci_scans_tracked_rust_only_and_refuses_missing_or_empty_targets(self):
        self.enable_checks()
        for path in ("benchmark/cases/unsafe/src/lib.rs", "outbox/sample.rs", "src/other file.rs", "untracked.rs"):
            p = self.repo / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(FIXTURE.read_bytes())
        self.run_cmd("git", "add", "programs", "src", "benchmark", "outbox")
        for engine in ("python", "rust-syn"):
            args = ["--engine", engine, "--ci-scope", "--format", "json"]
            report = json.loads(self.run_cmd(*CLI, ".", *args))
            self.assertEqual(sorted(report["files_scanned"]), ["programs/vault/src/lib.rs", "src/other file.rs"])
            self.assertEqual(report["sol003_suppressed"], 2)
            self.run_cmd(*CLI, "missing", *args, rc=2)
            self.run_cmd(*CLI, "benchmark", *args, rc=2)
            self.run_cmd(*CLI, "untracked.rs", *args, rc=2)
        self.run_cmd("git", "rm", "-q", "--cached", "programs/vault/src/lib.rs")
        self.source.unlink()
        report = json.loads(self.run_cmd(*CLI, ".", "--ci-scope", "--format", "json"))
        self.assertEqual(report["files_scanned"], ["src/other file.rs"])
        (self.repo / "src/link.rs").symlink_to(FIXTURE)
        self.run_cmd("git", "add", "src/link.rs")
        self.run_cmd(*CLI, ".", "--ci-scope", rc=2)

    def test_scanner_source_line_counter_is_not_a_financial_finding(self):
        for crate in ("rust_engine", "rust-ast-engine"):
            shutil.copytree(ROOT / crate / "src", self.repo / crate / "src")
            self.run_cmd("git", "add", crate)
        for engine in ("python", "rust-syn"):
            report = json.loads(self.run_cmd(*CLI, ".", "--ci-scope", "--engine", engine,
                                             "--format", "json", "--fail-on", "high"))
            self.assertIn("rust_engine/src/analyzer.rs", report["files_scanned"])
            self.assertGreater(report["lines_scanned"], 0)
            self.assertFalse(report.get("sol003_suppressed"))

    def test_hook_checks_staged_source_and_profile_even_after_unstaged_edits(self):
        self.enable_checks()
        self.run_cmd("git", "add", "programs", "Cargo.toml")
        self.source.write_text("fn safe() {}\n")
        (self.repo / "Cargo.toml").unlink()
        for engine in ("python", "rust-syn"):
            text = self.run_cmd("bash", ROOT / "scripts/solguard-pre-commit.sh", rc=1,
                                env=dict(os.environ, SOLGUARD_ENGINE=engine, SOLGUARD_FAIL_ON="high"))
            self.assertIn("SOL-003 suppressed: 1", text)
            self.assertIn("Commit blocked", text)
            self.assertNotIn("PASS", text)

    def test_workflow_blocks_removed_signer_with_no_inline_target(self):
        workflow = (ROOT / ".github/workflows/solguard-pr-review.yml").read_text()
        scan, review = [textwrap.dedent(block) for block in re.findall(
            r"^        run: \|\n((?:          .*\n)+)", workflow, re.M)]
        for script in ROOT.glob("*.py"):
            shutil.copyfile(script, self.repo / script.name)
        guard_policy = self.repo / "rust_engine/src/init_guard.json"
        guard_policy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "rust_engine/src/init_guard.json", guard_policy)
        guard = "    #[account(signer)]\n"
        guarded = FIXTURE.read_text().replace(" -= amount;", " = amount;").replace(
            "    pub authority: Signer<'info>,", guard + "    pub authority: AccountInfo<'info>,")
        self.source.write_text(guarded)
        base = self.commit("programs")
        self.source.write_text(guarded.replace(guard, ""))
        head = self.commit("programs")
        self.assertEqual(self.run_cmd("git", "diff", "--numstat", base, head).split()[:2], ["0", "1"])
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                env = dict(os.environ, GITHUB_TOKEN="", TARGET_PATH="programs", ENGINE=engine,
                           FAIL_ON="high", BASE_SHA=base, PR_HEAD_SHA=head, GITHUB_EVENT_NAME="pull_request",
                           SOLGUARD_AST_BIN=find_rust_engine_bin() or "")
                self.run_cmd("bash", "-eo", "pipefail", "-c", scan, env=env)
                payload = json.loads(self.run_cmd("bash", "-eo", "pipefail", "-c", review, rc=1, env=env))
                self.assertEqual(payload["event"], "REQUEST_CHANGES")
                self.assertTrue(payload["metadata"]["has_blocking"])
                self.assertIn("SOL-001", payload["body"])
                self.assertIn("programs/vault/src/lib.rs:14", payload["body"])
                self.assertEqual(payload["comments"], [])

    def test_actual_workflow_scripts_share_scope_and_review_only_new_lines(self):
        def commands(name):
            workflow = (ROOT / ".github/workflows" / name).read_text()
            self.assertIn("inputs.target_path || '.'", workflow)
            self.assertNotIn("__recommended", workflow)
            return [textwrap.dedent(block) for block in re.findall(
                r"^        run: \|\n((?:          .*\n)+)", workflow, re.M)]

        audit, gate = commands("solguard-audit.yml")
        scan, review = commands("solguard-pr-review.yml")
        for script in ROOT.glob("*.py"):
            shutil.copyfile(script, self.repo / script.name)
        guard_policy = self.repo / "rust_engine/src/init_guard.json"
        guard_policy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "rust_engine/src/init_guard.json", guard_policy)
        # A root crate without programs/, an existing HIGH, and a deliberately insecure fixture.
        root_lib = self.repo / "lib.rs"
        root_lib.write_bytes(FIXTURE.read_bytes())
        fixture = self.repo / "benchmark/cases/unsafe/lib.rs"
        fixture.parent.mkdir(parents=True)
        fixture.write_bytes(FIXTURE.read_bytes())
        base = self.commit("lib.rs", "benchmark")
        root_lib.write_text(root_lib.read_text() + "// unrelated change\n")
        head = self.commit("lib.rs")
        outputs = self.repo / "outputs"
        env = dict(os.environ, GITHUB_TOKEN="", TARGET_PATH=".", ENGINE="python", FAIL_ON="high",
                   GITHUB_EVENT_NAME="pull_request", GITHUB_OUTPUT=str(outputs),
                   SARIF_FILE="audit.sarif", BASE_SHA=base, PR_HEAD_SHA=head)

        def execute(block, rc=0):
            return self.run_cmd("bash", "-eo", "pipefail", "-c", block, env=env, rc=rc)

        execute(audit)
        self.assertIn("exit_code=0", outputs.read_text())
        execute(scan)
        self.assertEqual(json.loads((self.repo / "solguard-report.json").read_text())["files_scanned"], ["lib.rs"])
        self.assertEqual((self.repo / "audit.sarif").read_bytes(), (self.repo / "solguard-results.sarif").read_bytes())
        self.assertEqual(json.loads(execute(review))["event"], "COMMENT")
        root_lib.write_text(root_lib.read_text().replace("-= amount", "+= amount"))
        env.update(BASE_SHA=head, PR_HEAD_SHA=self.commit("lib.rs"))
        execute(scan)
        self.assertEqual(json.loads(execute(review, rc=1))["event"], "REQUEST_CHANGES")
        env.update(GITHUB_EVENT_NAME="push")
        execute(audit)
        self.assertIn("exit_code=1", outputs.read_text())
        env.update(EXIT_CODE="1")
        execute(gate, rc=1)
        env.update(TARGET_PATH="missing")
        execute(scan, rc=2)
        execute(audit, rc=2)


if __name__ == "__main__":
    unittest.main()
