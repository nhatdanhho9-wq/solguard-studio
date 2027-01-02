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
