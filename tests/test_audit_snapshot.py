"""Exercise actual Studio requests, including out-of-order network delivery."""
import json
from pathlib import Path
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

from playwright.sync_api import expect

import github_auditor
import server
import test_ui_playwright as ui


class AuditCoverage(unittest.TestCase):
    def test_omitted_sources_never_produce_clean_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.rs").write_text("fn good() {}")
            (root / "b.rs").write_bytes(b" " * (512 * 1024 + 1))
            (root / "c.rs").write_text("fn good2() {}")
            files, meta = github_auditor._collect_rust_files(root)
            self.assertEqual(len(files), 2)
            self.assertTrue(meta["truncated"])
            self.assertIn("512 KiB", " ".join(meta["scope_warnings"]))
            for cap in ("MAX_RS_FILES", "MAX_TOTAL_BYTES"):
                with patch.object(github_auditor, cap, 1 if cap == "MAX_RS_FILES" else 12):
                    subset, limited = github_auditor._collect_rust_files(root)
                    self.assertEqual(len(subset), 1)
                    self.assertTrue(limited["truncated"])
            report = server.audit_anchor_project(files)
            report["repo"] = meta
            for count in (0, 7):
                report["sol003_suppressed"] = count
                md = server.format_markdown_report(report)
                self.assertIn("Partial audit", md)
                self.assertIn("512 KiB", md)
                self.assertNotIn("PASS", md)
                self.assertNotIn("passed with", md)
                if count:
                    self.assertIn("SOL-003 suppressed: 7", md)
                    self.assertIn("panic", md)


class StudioSnapshot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        harness = ui.TestSolGuardPlaywrightUI
        harness.setUpClass()
        cls.addClassCleanup(harness.tearDownClass)
        cls.studio = harness()

    def setUp(self):
        ctx, self.page, self.console, errors = self.studio._new_tracked_page(390, 844)
        self.addCleanup(ctx.close)
        self.addCleanup(lambda: self.assertEqual(errors, []))
        self.page.set_default_timeout(5000)
        self.page.goto(self.studio.base_url, wait_until="networkidle")
        self.meta = self.page.locator("#auditMeta")
        self.export = self.page.locator("#btnExportMarkdown")

    def test_http_413_missing_inconsistent_and_empty_input(self):
        p = self.page
        # Exercise the actual server limit without a slow multi-megabyte key sequence.
        p.locator("#code").evaluate("""(field, limit) => {
            field.value = 'x'.repeat(limit + 1);
            field.dispatchEvent(new Event('input'));
        }""", server.MAX_BODY_BYTES)
        with p.expect_response("**/api/audit") as response:
            p.click("#btnRunAudit")
        self.assertEqual(response.value.status, 413)
        expect(self.meta).to_contain_text("413")
        expect(self.export).to_be_disabled()
        expect(p.locator("#scoreNum")).to_have_text("--")
        expect(p.locator("#findingsList")).not_to_contain_text("Zero")
        p.fill("#code", "fn retry() {}")
        for data in ({"ok": True}, {"findings": [], "total_findings": 1}, {"ok": False, "findings": []}):
            p.route("**/api/audit", lambda route: route.fulfill(json=data), times=1)
            p.click("#btnRunAudit")
            expect(self.meta).to_contain_text("Audit failed")
            expect(self.export).to_be_disabled()
            expect(p.locator("#scoreNum")).to_have_text("--")
            expect(p.locator("#findingsList")).not_to_contain_text("Zero")
            expect(p.locator("#sevCounts")).to_be_empty()
            expect(p.locator("#accountGraphStrip")).to_be_hidden()
        p.fill("#code", "  ")
        p.click("#btnRunAudit")
        expect(self.meta).to_contain_text("source")
        expect(self.export).to_be_disabled()
        p.click("#btnLoadSec")
        expect(self.export).to_be_enabled()
        expect(p.locator("#sevCounts")).to_contain_text("PASSED")

    def test_late_response_cannot_replace_newer_snapshot_or_export(self):
        p = self.page
        held = []
        p.route("**/api/audit", lambda route: held.append((route, route.fetch())), times=1)
        p.click("#btnLoadSec")
        expect(self.export).to_be_disabled()
        p.click("#btnLoadVuln")
        expect(self.export).to_be_enabled()
        route, response = held.pop()
        with p.expect_response("**/api/audit"):
            route.fulfill(response=response)
        p.fill("#code", "fn unpublished() {}")
        expect(p.locator("#auditChanged")).to_be_visible()
        expect(p.locator("#findingsList .finding")).to_have_count(12)
        with p.expect_download() as download, p.expect_request("**/api/export-markdown") as request:
            self.export.click()
        body = request.value.post_data_json
        self.assertNotIn("unpublished", json.dumps(body))
        self.assertNotIn("file_sources", body["report"])
        self.assertIn("**Total Findings**: 12", download.value.path().read_text())
        self.assertEqual(self.console, [])

    def test_fallback_uses_returned_engine(self):
        p = self.page
        with patch.object(server, "audit_source_with_rust_engine", side_effect=RuntimeError):
            p.click("#engBtnRust")
            expect(self.meta).to_contain_text("python-stdlib-fallback")
            expect(p.locator("#rustEnginePill")).to_contain_text("Python")
            expect(p.locator("#sevCounts")).not_to_contain_text("RUST")
            with p.expect_download() as dl:
                self.export.click()
            self.assertIn("python-stdlib-fallback", dl.value.path().read_text())
        self.assertEqual(self.console, [])

    def test_github_scope_warning_and_suppression_survive_download(self):
        p = self.page
        report = server.audit_anchor_source("fn safe() {}")
        report.update(ok=True, files_count=1, engine_used="python-stdlib", sol003_suppressed=3,
                      repo={"slug": "example/program", "truncated": True})
        p.click("#tabBtnGithub")
        p.fill("#ghUrl", "example/program")
        p.route("**/api/audit-github", lambda route: route.fulfill(json=report))
        p.click("#btnAuditGithub")
        panel = p.locator("#panel-github")
        expect(panel).to_contain_text("Partial audit")
        expect(panel).to_contain_text("SOL-003 suppressed: 3")
        expect(panel).not_to_contain_text("Zero Critical")
        self.assertEqual(p.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)
        with p.expect_download() as dl:
            p.click("#btnExportGhMd")
        text = dl.value.path().read_text()
        self.assertIn("SOL-003 suppressed: 3", text)
        self.assertNotIn("PASS", text)
        report["repo"]["truncated"] = False
        p.click("#btnAuditGithub")
        expect(panel).not_to_contain_text("Partial audit")
        expect(panel).to_contain_text("SOL-003 suppressed: 3")
        expect(panel).not_to_contain_text("Zero Critical")
        report["sol003_suppressed"] = 0
        p.click("#btnAuditGithub")
        expect(panel).to_contain_text("Zero Critical")
        self.assertEqual(self.console, [])

    def test_export_rejects_malformed_snapshots_and_ambiguous_inputs(self):
        api = self.page.request
        good = api.post(self.studio.base_url + "/api/audit", data={"source": "fn good() {}"}).json()
        for bad in ({"counts": {}}, {"counts": {**good["counts"], "HIGH": 1}},
                    {"total_findings": False}, {"repo": "unknown"}, {"repo": {"truncated": "false"}},
                    {"files_scanned": ["lib.rs", "lib.rs"]}, {"sol003_suppressed": -1},
                    {"parse_warnings": {}}, {"ok": False}, {"findings": None}):
            with self.subTest(bad=bad):
                response = api.post(self.studio.base_url + "/api/export-markdown",
                                    data={"report": {**good, **bad}, "source": "fn other() {}"})
                self.assertEqual(response.status, 400)
                self.assertEqual(response.json()["error"], "invalid_report")
        f = {"filename": "lib.rs", "source": "fn good() {}"}
        for files in ([f, {**f, "filename": " lib.rs "}], [{**f, "source": "  "}]):
            response = api.post(self.studio.base_url + "/api/audit-project", data={"files": files})
            self.assertEqual(response.status, 400)

    def test_rust_parse_warning_is_not_a_clean_scan(self):
        self.page.click("#engBtnRust")
        expect(self.meta).to_contain_text("solguard-ast")
        self.page.fill("#code", "fn incomplete(")
        self.page.click("#btnRunAudit")
        expect(self.meta).to_contain_text("Partial audit")
        expect(self.page.locator("#scoreNum")).to_have_text("--")
        expect(self.page.locator("#findingsList")).not_to_contain_text("Zero Critical")
        with self.page.expect_download() as dl:
            self.export.click()
        text = dl.value.path().read_text()
        self.assertIn("Rust parsing warnings", text)
        self.assertNotIn("PASS", text)

    def test_late_clean_github_result_cannot_hide_partial_audit(self):
        first_started, release_first = Event(), Event()
        p = self.page
        report = server.audit_anchor_source("fn safe() {}")
        report.update(ok=True, files_count=1, engine_used="python-stdlib")

        def clone(url, **kwargs):
            if url == "example/first":
                first_started.set()
                if not release_first.wait(10):
                    return {"ok": False, "error": "timeout"}
                return {**report, "repo": {"slug": url, "truncated": False}}
            return {**report, "repo": {"slug": "example/second", "truncated": True},
                    "sol003_suppressed": 11}

        with patch.object(server, "audit_github_repo", side_effect=clone):
            p.click("#tabBtnGithub")
            p.fill("#ghUrl", "example/first")
            p.click("#btnAuditGithub")
            try:
                self.assertTrue(first_started.wait(3))
                p.locator('[id^="ghPreset_"]').first.click()
                expect(p.locator("#ghSummaryGrid")).to_contain_text("SOL-003 suppressed: 11")
                with p.expect_response("**/api/audit-github"):
                    release_first.set()
            finally:
                release_first.set()
            with p.expect_download() as dl:
                p.click("#btnExportGhMd")
            md = dl.value.path().read_text()
            self.assertIn("example/second", md)
            self.assertNotIn("example/first", md)
            self.assertIn("SOL-003 suppressed: 11", md)
            self.assertIn("Partial audit", md)
            self.assertNotIn("PASS", md)
            self.assertEqual(self.console, [])

    def test_python_non_rust_input_reports_review_not_100_pass(self):
        p = self.page
        p.click("#engBtnPython")
        expect(self.meta).to_contain_text("python-stdlib")
        for non_rust in ("hello world this is not rust", "// only a comment\n/* nothing here */"):
            with self.subTest(text=non_rust[:24]):
                p.fill("#code", non_rust)
                expect(p.locator("#btnLoadVuln")).to_have_attribute("aria-pressed", "false")
                expect(p.locator("#fname")).to_contain_text("edited")
                p.click("#btnRunAudit")
                expect(self.meta).to_contain_text("Review required")
                expect(p.locator("#auditWarningBanner")).to_be_visible()
                expect(p.locator("#auditWarningBanner")).to_contain_text("Review required")
                expect(p.locator("#scoreNum")).to_have_text("--")
                expect(p.locator("#scoreGrade")).to_have_text("Review")
                expect(p.locator("#sevCounts")).not_to_contain_text("PASSED")
                expect(p.locator("#findingsList")).not_to_contain_text("Zero Critical")
                expect(p.locator("#findingsList")).to_contain_text("Review required")
                self.assertEqual(p.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)
                with p.expect_download() as dl:
                    self.export.click()
                md = dl.value.path().read_text()
                self.assertIn("REVIEW", md)
                self.assertNotIn("100/100", md)
                self.assertNotIn("PASS", md)
        self.assertEqual(self.console, [])

    def test_tab2_input_changes_mark_report_stale_disable_export_and_keep_engine_pill_honest(self):
        for width, height in ((1440, 900), (390, 844)):
            with self.subTest(size=f"{width}x{height}"):
                ctx, p, console, errors = self.studio._new_tracked_page(width, height)
                self.addCleanup(ctx.close)
                self.addCleanup(lambda e=errors, c=console: self.assertEqual(e + c, []))
                p.set_default_timeout(5000)
                p.goto(self.studio.base_url, wait_until="networkidle")
                p.click("#tabBtnGithub")

                rust_report = server.audit_anchor_source("fn safe() {}")
                rust_report.update(
                    ok=True,
                    files_count=1,
                    engine_used="solguard-ast-rust-syn-2.0",
                    repo={"slug": "example/program", "subdir": "programs", "branch": "main", "truncated": False},
                )
                py_report = server.audit_anchor_source("fn safe() {}")
                py_report.update(
                    ok=True,
                    files_count=1,
                    engine_used="python-stdlib",
                    repo={"slug": "example/program", "subdir": "programs", "branch": "main", "truncated": False},
                )

                def respond(route):
                    req_body = route.request.post_data_json or {}
                    payload = rust_report if req_body.get("engine") == "rust-syn" else py_report
                    route.fulfill(json=payload)

                p.route("**/api/audit-github", respond)
                p.fill("#ghUrl", "example/program")
                p.fill("#ghSubdir", "programs")
                p.fill("#ghBranch", "main")
                if p.locator("#engBtnRust").is_enabled():
                    p.select_option("#ghEngine", "rust-syn")
                    p.click("#btnAuditGithub")
                    expect(p.locator("#ghStatusMsg")).to_contain_text("solguard-ast-rust-syn-2.0")
                    expect(p.locator("#rustEnginePill")).to_contain_text("Active: Rust syn 2.0 AST")
                    expect(p.locator("#ghAuditChanged")).to_be_hidden()
                    expect(p.locator("#btnExportGhMd")).to_be_enabled()

                    # Switching Rust -> Python without re-auditing must NOT contradict the displayed Rust report
                    p.select_option("#ghEngine", "python")
                    expect(p.locator("#ghAuditChanged")).to_be_visible()
                    expect(p.locator("#btnExportGhMd")).to_be_disabled()
                    expect(p.locator("#rustEnginePill")).to_contain_text("Report: Rust syn 2.0 AST (re-audit for Python)")
                    self.assertEqual(p.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)

                    # Reverting engine restores fresh state
                    p.select_option("#ghEngine", "rust-syn")
                    expect(p.locator("#ghAuditChanged")).to_be_hidden()
                    expect(p.locator("#btnExportGhMd")).to_be_enabled()
                    expect(p.locator("#rustEnginePill")).to_contain_text("Active: Rust syn 2.0 AST")

                # Changing repo URL, subdir, or branch immediately marks stale & disables Export
                for selector, orig_val, new_val in (
                    ("#ghUrl", "example/program", "example/other-repo"),
                    ("#ghSubdir", "programs", "crates"),
                    ("#ghBranch", "main", "develop"),
                ):
                    p.fill(selector, new_val)
                    expect(p.locator("#ghAuditChanged")).to_be_visible()
                    expect(p.locator("#btnExportGhMd")).to_be_disabled()
                    self.assertTrue(p.locator("#ghSummaryGrid").evaluate("el => el.classList.contains('stale-report')"))
                    self.assertEqual(p.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)
                    p.fill(selector, orig_val)
                    expect(p.locator("#ghAuditChanged")).to_be_hidden()
                    expect(p.locator("#btnExportGhMd")).to_be_enabled()

                # Switching Python -> Rust after a Python audit must NOT falsely claim fallback
                p.select_option("#ghEngine", "python")
                p.click("#btnAuditGithub")
                expect(p.locator("#ghStatusMsg")).to_contain_text("python-stdlib")
                expect(p.locator("#btnExportGhMd")).to_be_enabled()
                if p.locator("#engBtnRust").is_enabled():
                    p.select_option("#ghEngine", "rust-syn")
                    expect(p.locator("#ghAuditChanged")).to_be_visible()
                    expect(p.locator("#btnExportGhMd")).to_be_disabled()
                    expect(p.locator("#rustEnginePill")).to_contain_text("Report: Python stdlib (re-audit for Rust)")
                    expect(p.locator("#rustEnginePill")).not_to_contain_text("fallback")

                # Editing ghUrl while a GitHub request is in flight immediately flags stale upon arrival
                held = []
                p.unroute("**/api/audit-github")
                p.route("**/api/audit-github", lambda route: held.append(route), times=1)
                p.select_option("#ghEngine", "python")
                p.click("#btnAuditGithub")
                p.wait_for_function("() => document.getElementById('btnAuditGithub').disabled")
                p.fill("#ghUrl", "example/edited-while-inflight")
                held.pop().fulfill(json=py_report)
                expect(p.locator("#ghSummaryGrid")).to_be_visible()
                expect(p.locator("#ghAuditChanged")).to_be_visible()
                expect(p.locator("#btnExportGhMd")).to_be_disabled()
                self.assertEqual(p.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)
