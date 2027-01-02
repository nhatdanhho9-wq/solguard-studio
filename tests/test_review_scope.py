"""Validate audit coverage independently of finding counts."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from auditor import audit_anchor_project, audit_anchor_source, SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT
from pr_comment_bot import build_pr_review_payload, parse_unified_diff_lines
from rust_engine_bridge import find_rust_engine_bin
from server import _valid_export_report, format_markdown_report
from solguard_cli import build_sarif, format_text_report, scan_incomplete, should_fail


class ScopeReview(unittest.TestCase):
    def test_unsupported_input_does_not_hide_behind_a_valid_file(self):
        for bad in ("fn unfinished() fn valid() {}", "fn first<T>() pub fn second<U>() {}",
                    "fn broken() -> u64 fn next() {}", "fn incomplete() where T: Copy fn next() {}",
                    "pub fn broken(cb: fn(u32)) /* gap */ fn second() {}",
                    "implementation;", "impl;", "impl Foo;", "impl<T> {}", "impl Foo for {}",
                    "impl<T> Foo<T>;", "impl {}", "impl2 {}", "impl_name {}", "implements Foo {}",
                    "fn ok() {} implementation;", "implementation; fn ok() {}", "pub fn bad();",
                    "enum Invalid;", "trait Missing;", "const VALUE: u8 = ;", "use foo::;",
                    "fn ok() {} impl Bar;", "not a fn main() {}", "struct 123;", "impl 23 {}",
                    'fn ok() {} "str";', "fn ok() {} #[attr]", "type Alias = ;",
                    "", "hello world", "// fn fake() {}", "/* fn fake() {} */",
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

    def test_github_directory_link_incomplete(self):
        from github_auditor import audit_github_repo

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("programs", "separate"):
                (root / name).mkdir()
                (root / name / "lib.rs").write_text("pub fn ok() {}", encoding="utf-8")
            (root / "programs" / "linked").symlink_to("../separate", target_is_directory=True)
            for args in (["init", "-q"], ["add", "programs", "separate"],
                         ["-c", "user.name=Tests", "-c", "user.email=test@example.org", "commit", "-qm", "fixture"]):
                subprocess.run(["git", *args], check=True, cwd=root)
            env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{root.as_uri()}.insteadOf",
                   "GIT_CONFIG_VALUE_0": "https://github.com/demo/local.git", "GIT_ALLOW_PROTOCOL": "file"}
            with patch.dict(os.environ, env):
                for engine in ("python", "rust-syn"):
                    with self.subTest(engine=engine):
                        report = audit_github_repo("demo/local", subdir="programs", engine=engine)
                        self.assertTrue(report["ok"], report)
                        self.assertIn(engine, report["engine_used"])
                        self.assertEqual(report["files_scanned"], ["programs/lib.rs"])
                        self.assertTrue(report["repo"]["truncated"])
                        self.assertIn("symlink", " ".join(report["repo"]["scope_warnings"]).lower())
                        self.assertIsNone(report["security_score"])
                        self.assertEqual(report["grade"], "REVIEW")
                        self.assertIn("REVIEW", format_markdown_report(report))
                        self.assertNotIn("100/100", format_markdown_report(report))

    def test_rust_structures_and_escaped_delimiters(self):
        for good in ("fn ok(f: fn(u8) -> u8) -> fn(u8) -> u8 { f }",
                     "pub fn ok<F: Fn(u64) -> u64>(f: F) where F: Copy {}",
                     SAMPLE_SECURE_VAULT, "impl Vault {}", "impl<T> Vault<T> {}",
                     "impl<'a, T> From<&'a T> for State<T> where T: Copy { fn from(x: &'a T) -> Self { todo!() } }",
                     "unsafe impl Send for Foo {}", "impl crate::State { fn new() {} }",
                     "use crate::{a, b};", "const X: &str = \"value\";", "fn implementation() {}",
                     "fn safe() {}", "pub(crate) mod state;", "const unsafe fn test() {}",
                     "type Alias = Vec<u64>;",
                     'pub fn test() { let s = r#"}["#; /* } */ }',
                     "fn sample<'a>(a: &'a str) { let ch = '('; }",
                     "#![allow(dead_code)]\npub struct Key(u64);"):
            with self.subTest(good=good[:50]):
                self.assertFalse(scan_incomplete(audit_anchor_source(good)))

    def test_json_withholds_scores_for_incomplete_or_suppressed_scans(self):
        from rust_engine_bridge import audit_with_rust_engine
        for audit in (audit_anchor_project, audit_with_rust_engine):
            for files in ({}, {"invalid.rs": "implementation;"}, {"empty.rs": ""}):
                with self.subTest(engine=audit.__name__, files=files):
                    report = audit(files)
                    self.assertEqual(report["grade"], "REVIEW")
                    self.assertIsNone(report["security_score"])
                    if files:
                        self.assertTrue(_valid_export_report(report))
            with tempfile.TemporaryDirectory() as root:
                Path(root, "Cargo.toml").write_text("[profile.release]\noverflow-checks = true\n")
                source = Path("benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs")
                Path(root, "lib.rs").write_bytes(source.read_bytes())
                report = audit(root)
                self.assertGreater(report["sol003_suppressed"], 0)
                self.assertEqual(report["grade"], "REVIEW")
                self.assertIsNone(report["security_score"])
                self.assertTrue(_valid_export_report(report))
        clean = audit_anchor_source("fn main() {}")
        self.assertFalse(_valid_export_report(dict(clean, security_score=None, grade="REVIEW")))

    def test_read_and_walk_errors_preserve_findings_and_force_review(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "valid.rs").write_text(SAMPLE_VULNERABLE_VAULT)
            Path(root, "denied.rs").write_text("fn hidden() {}")
            private = Path(root, "private")
            private.mkdir()
            real_open, real_scandir = open, os.scandir

            def read(path, *args, **kwargs):
                if Path(path).name == "denied.rs":
                    raise PermissionError(13, "denied", str(path))
                return real_open(path, *args, **kwargs)

            def walk(path):
                if Path(path) == private:
                    raise PermissionError(13, "denied", str(path))
                return real_scandir(path)

            with patch("builtins.open", read), patch("os.scandir", walk):
                report = audit_anchor_project(root)
            self.assertEqual(report["files_scanned"], ["valid.rs"])
            self.assertGreater(report["total_findings"], 0)
            warnings = " ".join(report["scope_warnings"])
            for path in ("denied.rs", "private"):
                self.assertIn(path, warnings)
            self.assertTrue(should_fail(report, "critical"))
            self.assertIsNone(report["security_score"])
            self.assertIn("REVIEW", format_markdown_report(report))

    def test_cli_and_extension_keep_coverage_errors_in_both_engines(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "ok.rs").write_text("fn good() {}")
            Path(root, "broken.rs").symlink_to(Path(root, "missing"))
            Path(root, "binary.rs").write_bytes(b"fn good() {} // \xff")
            for engine in ("python", "rust-syn"):
                cli = [sys.executable, "solguard_cli.py", "scan", root, "--engine", engine,
                       "--format", "json", "--fail-on", "high"]
                extension = ["node", "-e", """
const {runSolGuardScan} = require('./vscode-extension/out/scanner.js');
runSolGuardScan(process.argv[1], process.argv[2], process.cwd(), process.argv[3])
    .then(report => console.log(JSON.stringify(report)));
""", root, sys.executable, engine]
                for command, rc in ((cli, 1), (extension, 0)):
                    with self.subTest(engine=engine, command=command[0]):
                        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
                        self.assertEqual(result.returncode, rc, result.stderr)
                        report = json.loads(result.stdout)
                        self.assertEqual(report["files_scanned"], ["ok.rs"])
                        self.assertEqual(report["grade"], "REVIEW")
                        self.assertIsNone(report["security_score"])
                        warnings = " ".join(report["scope_warnings"])
                        for path in ("broken.rs", "binary.rs"):
                            self.assertIn(path, warnings)
                        self.assertIn("REVIEW", format_text_report(report, root))
                        self.assertFalse(build_sarif(report, root)["runs"][0]["invocations"][0]["executionSuccessful"])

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

    def test_native_scan_does_not_silently_skip_a_broken_symlink(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "valid.rs").write_text("fn good() {}")
            Path(root, "broken.rs").symlink_to(Path(root, "missing"))
            result = subprocess.run([find_rust_engine_bin(), "scan", root, "--format", "text"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("broken.rs", result.stderr)
            self.assertNotIn("PASS", result.stdout)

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

    def test_nested_and_tuple_glued_declarations_cannot_score_clean(self):
        glued = (
            "mod m { fn unfinished() fn valid() {} }",
            "impl Foo { fn unfinished() fn valid() {} }",
            "trait Demo { fn unfinished() fn valid() {} }",
            "pub mod program {\n    pub fn unfinished() fn valid() {}\n}",
            "struct Foo(u64) struct Bar(u8);",
            "fn ok() {} struct Foo(u64) struct Bar(u8);",
            "fn unfinished() -> u64 struct Bar {}",
            "fn unfinished() " * 40 + "fn valid() {}",
        )
        for source in glued:
            with self.subTest(source=source[:48]):
                report = audit_anchor_source(source)
                self.assertEqual(report["grade"], "REVIEW", source)
                self.assertIsNone(report["security_score"])
                rendered = format_markdown_report(report)
                self.assertIn("REVIEW", rendered)
                self.assertNotIn("100/100", rendered)
                self.assertNotIn("PASS", rendered)
        for source in ("struct Key(u64);", "struct Pair<T>(T) where T: Clone;",
                       "mod m { pub fn ok() -> Result<()> { Ok(()) } }",
                       "fn a() {} fn b() {}"):
            with self.subTest(source=source):
                self.assertFalse(scan_incomplete(audit_anchor_source(source)))

    def test_symlink_dirs_and_glued_source_across_cli_http_and_extension(self):
        import threading
        import urllib.request
        from server import SolGuardHTTPServer, SolGuardHandler

        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            root = parent / "scan"
            root.mkdir()
            (root / "ok.rs").write_text("fn main() {}\n", encoding="utf-8")
            outside = parent / "outside"
            outside.mkdir()
            (outside / "hidden.rs").write_text("fn hidden_marker() {}\n", encoding="utf-8")
            (root / "vendor").symlink_to(outside, target_is_directory=True)
            (root / "tests").symlink_to(outside, target_is_directory=True)
            (root / ".vendor").symlink_to(outside, target_is_directory=True)
            (root / "broken").symlink_to(parent / "missing-dir")
            for engine in ("python", "rust-syn"):
                result = subprocess.run(
                    [sys.executable, "solguard_cli.py", "scan", str(root), "--engine", engine,
                     "--format", "json", "--fail-on", "high"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["files_scanned"], ["ok.rs"])
                self.assertEqual(report["grade"], "REVIEW")
                self.assertIsNone(report["security_score"])
                warnings = " ".join(report["scope_warnings"])
                for name in ("vendor", "tests", ".vendor", "broken"):
                    self.assertIn(name, warnings)
                self.assertIn("skipped directory symlink", warnings)
                self.assertNotIn("hidden_marker", result.stdout)
            extension = subprocess.run(
                ["node", "-e", """
const {runSolGuardScan} = require('./vscode-extension/out/scanner.js');
runSolGuardScan(process.argv[1], process.argv[2], process.cwd(), 'python')
    .then(report => console.log(JSON.stringify(report)));
""", str(root), sys.executable],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(extension.returncode, 0, extension.stderr)
            extension_report = json.loads(extension.stdout)
            self.assertEqual(extension_report["grade"], "REVIEW")
            self.assertIsNone(extension_report["security_score"])
            self.assertIn("vendor", " ".join(extension_report["scope_warnings"]))
            self.assertNotIn("hidden_marker", extension.stdout)

        httpd = SolGuardHTTPServer(("127.0.0.1", 0), SolGuardHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.shutdown)
        self.addCleanup(httpd.server_close)
        port = httpd.server_address[1]

        def post(body):
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/audit",
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(request, timeout=20) as response:
                self.assertEqual(response.status, 200)
                return json.loads(response.read().decode())

        for engine in ("python", "rust-syn"):
            report = post({"source": "mod m { fn unfinished() fn valid() {} }", "engine": engine, "filename": "lib.rs"})
            self.assertEqual(report["grade"], "REVIEW")
            self.assertIsNone(report["security_score"])
            self.assertNotIn("100/100", format_markdown_report(report))
        clean = post({"source": "fn main() {}", "engine": "python", "filename": "lib.rs"})
        self.assertEqual(clean["security_score"], 100)
        self.assertNotEqual(clean["grade"], "REVIEW")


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
            for engine, source in (("Python", "implementation;"), ("Rust", "implementation;"), ("Python", "hello world"), ("Rust", "pub fn bad("),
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
