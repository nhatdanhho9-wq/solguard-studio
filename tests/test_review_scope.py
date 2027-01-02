"""Validate audit coverage independently of finding counts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from auditor import audit_anchor_project, audit_anchor_source, SAMPLE_SECURE_VAULT
from pr_comment_bot import build_pr_review_payload, parse_unified_diff_lines
from rust_engine_bridge import find_rust_engine_bin
from server import _valid_export_report, format_markdown_report
from solguard_cli import build_sarif, format_text_report, scan_incomplete, should_fail


class ScopeReview(unittest.TestCase):
    def test_unsupported_input_does_not_hide_behind_a_valid_file(self):
        for bad in ("", "hello world", "// fn fake() {}", "/* fn fake() {} */",
                    '"fn fake() {}"', 'r#"pub fn fake() {}"#', "#[program]", "pub fn x(",
                    "use this as an example", "fn x() { [) }", "fn x() {} trailing junk",
                    "fn ok() {} /* unfinished", "fn ok() {} fn broken()", "fn main() { let x = ; }"):
            with self.subTest(bad=bad):
                report = audit_anchor_project({"good.rs": SAMPLE_SECURE_VAULT, "bad.rs": bad})
                self.assertTrue(scan_incomplete(report))
                self.assertIn("bad.rs", report["scope_warnings"][0])
                self.assertTrue(should_fail(report, "high"))
                self.assertFalse(should_fail(report, "none"))
                self.assertTrue(_valid_export_report(report))
                for rendered in (format_markdown_report(report), format_text_report(report, "."),
                                 json.dumps(build_sarif(report, ".")),
                                 build_pr_review_payload(report, changed_lines={})["body"]):
                    self.assertIn("REVIEW", rendered)
                    self.assertNotIn("100/100", rendered)
                    self.assertNotIn("PASS", rendered)

    def test_rust_structures_and_escaped_delimiters(self):
        for good in (SAMPLE_SECURE_VAULT, "fn safe() {}", "pub(crate) mod state;",
                     'pub fn test() { let s = r#"}["#; /* } */ }',
                     "fn sample<'a>(a: &'a str) { let ch = '('; }",
                     "#![allow(dead_code)]\npub struct Key(u64);"):
            with self.subTest(good=good[:50]):
                self.assertFalse(scan_incomplete(audit_anchor_source(good)))

    def test_empty_manifest_without_diff_hunks(self):
        for path in ("Cargo.toml", "programs/other vault/Cargo.toml"):
            for mode in ("new file", "deleted file"):
                diff = f"diff --git a/{path} b/{path}\n{mode} mode 100644\n"
                self.assertEqual(parse_unified_diff_lines(diff), {path: set()})

    def test_no_files_cannot_receive_a_grade_in_markdown(self):
        markdown = format_markdown_report(audit_anchor_project({}))
        self.assertIn("REVIEW", markdown)
        self.assertNotIn("PASS", markdown)
        self.assertNotIn("100/100", markdown)

    def test_malformed_scope_is_rejected(self):
        report = audit_anchor_source("fn good() {}")
        for value in ({}, "bad", False, [None]):
            self.assertFalse(_valid_export_report(dict(report, scope_warnings=value)))

    def test_native_directory_scan_rejects_an_unreadable_source(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "good.rs").write_text("fn good() {}")
            Path(root, "bad.rs").write_bytes(bytes([255]))
            result = subprocess.run([find_rust_engine_bin(), "scan", root, "--format", "text"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("bad.rs", result.stderr)
            self.assertNotIn("PASS", result.stdout)

    def test_cli_and_native_sarif_show_incomplete_scan(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "lib.rs")
            path.write_text("fn incomplete(")
            for command in ([sys.executable, "solguard_cli.py", "scan", str(path), "--engine", "python"],
                            [find_rust_engine_bin(), "scan", str(path)]):
                result = subprocess.run([*command, "--fail-on", "high", "--format", "sarif"],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("REVIEW", json.loads(result.stdout)["runs"][0]["invocations"][0]
                              ["toolExecutionNotifications"][0]["message"]["text"])

    def test_comment_only_files_and_missing_profiles_force_review(self):
        from rust_engine_bridge import audit_with_rust_engine
        files = {"good.rs": "fn main() {}", "empty.rs": "// only a comment"}
        for audit in (audit_anchor_project, audit_with_rust_engine):
            report = audit(files)
            self.assertTrue(scan_incomplete(report))
            self.assertTrue(should_fail(report, "high"))
            self.assertIn("REVIEW", format_markdown_report(report))
            self.assertFalse(build_sarif(report, ".")["runs"][0]["invocations"][0]["executionSuccessful"])
        payload = build_pr_review_payload(audit_anchor_source("fn good() {}"),
                                          changed_lines={"some/Cargo.toml": {1}})
        self.assertIn("REVIEW", payload["body"])
        self.assertTrue(payload["metadata"]["has_blocking"])
        self.assertEqual(payload["comments"], [])


class StudioScopeReview(unittest.TestCase):
    def test_invalid_source_in_studio_and_download(self):
        from playwright.sync_api import expect
        from test_ui_playwright import TestSolGuardPlaywrightUI as Browser
        Browser.setUpClass()
        self.addCleanup(Browser.tearDownClass)
        studio = Browser()
        for width, height in ((1440, 900), (390, 844)):
            context, page, console, errors = studio._new_tracked_page(width, height)
            self.addCleanup(context.close)
            page.goto(studio.base_url, wait_until="networkidle")
            for engine, source in (("Python", "hello world"), ("Rust", "pub fn bad("),
                                   ("Python", "// fn fake() {}")):
                with self.subTest(width=width, engine=engine, source=source):
                    page.locator("#engBtn" + engine).click()
                    expect(page.locator("#btnExportMarkdown")).to_be_enabled()
                    page.locator("#code").fill(source)
                    # Switching engines also starts an audit. Match the edited source.
                    with page.expect_response(lambda r: r.url.endswith("/api/audit")
                                              and r.request.method == "POST"
                                              and r.request.post_data_json.get("source") == source) as response:
                        page.locator("#btnRunAudit").click()
                    report = response.value.json()
                    self.assertIn(engine.lower(), report["engine_used"].lower())
                    self.assertTrue(scan_incomplete(report))
                    expect(page.locator("#scoreGrade")).to_have_text("Review")
                    expect(page.locator("#scoreNum")).to_have_text("--")
                    expect(page.locator("#sevCounts .b-pass")).to_have_count(0)
                    with page.expect_download() as download:
                        page.locator("#btnExportMarkdown").click()
                    markdown = Path(download.value.path()).read_text(encoding="utf-8")
                    self.assertIn("REVIEW", markdown)
                    self.assertNotIn("PASS", markdown)
                    self.assertNotIn("100/100", markdown)
                    self.assertEqual(page.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)
                    self.assertEqual(console + errors, [])
