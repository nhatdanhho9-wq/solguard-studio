#!/usr/bin/env python3
"""Real headless Chromium Playwright UI E2E & Markdown Export verification for SolGuard Studio."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from playwright.sync_api import sync_playwright

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT
from inspector_server import Handler as StandaloneInspectorHandler
from server import SAMPLE_TOKEN2022_MULTIFILE, SolGuardHandler

ROOT = pathlib.Path(__file__).resolve().parent


def _clean_browser_env() -> dict[str, str]:
    """Return a clean environment dict that avoids invalid DBus addresses in headless runners."""
    env = dict(os.environ)
    dbus_addr = env.get("DBUS_SESSION_BUS_ADDRESS", "")
    if dbus_addr:
        if dbus_addr.startswith("unix:path="):
            sock_path = dbus_addr.split("unix:path=", 1)[1].split(",", 1)[0]
            if not sock_path or not os.path.exists(sock_path):
                env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        elif not dbus_addr.startswith(("unix:", "tcp:")):
            env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    return env


def _find_system_chromium_bins() -> list[str]:
    """Discover installed Chromium / Google Chrome executables on Linux/macOS hosts."""
    bins: list[str] = []
    seen: set[str] = set()

    def _add(path_str: str | None) -> None:
        if not path_str:
            return
        resolved = os.path.realpath(path_str)
        if os.path.isfile(path_str) and os.access(path_str, os.X_OK) and resolved not in seen:
            seen.add(resolved)
            bins.append(path_str)

    for env_key in ("SOLGUARD_CHROME_BIN", "CHROME_BIN", "PLAYWRIGHT_CHROME_EXECUTABLE_PATH"):
        _add(os.environ.get(env_key))

    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        _add(shutil.which(name))

    for known_path in (
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/opt/google/chrome/chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/snap/bin/chromium",
    ):
        _add(known_path)

    return bins


def _launch_chromium(pw):
    """Launch real headless Chromium using Playwright binary or system Google Chrome fallback.

    Avoids --single-process / --no-zygote which cause Chromium 158+ to crash with
    SIGTRAP under clean/systemd environments without an active D-Bus session.
    """
    safe_args = [
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--disable-background-networking",
        "--disable-extensions",
        "--no-first-run",
    ]
    launch_env = _clean_browser_env()
    errors: list[str] = []

    candidates: list[tuple[str, dict]] = [
        ("playwright-bundled", {"headless": True, "args": safe_args, "env": launch_env}),
    ]
    for exe in _find_system_chromium_bins():
        candidates.append(
            (
                f"system:{exe}",
                {
                    "headless": True,
                    "executable_path": exe,
                    "args": safe_args,
                    "env": launch_env,
                },
            )
        )
    candidates.append(
        (
            "playwright-channel:chrome",
            {"headless": True, "channel": "chrome", "args": safe_args, "env": launch_env},
        )
    )

    for label, kwargs in candidates:
        try:
            browser = pw.chromium.launch(**kwargs)
            if browser.is_connected():
                return browser
            browser.close()
        except Exception as exc:
            errors.append(f"{label}: {exc}")

    raise RuntimeError(
        "Failed to launch headless Chromium across all candidates:\n" + "\n".join(errors)
    )


class TestSolGuardPlaywrightUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), SolGuardHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

        cls.standalone_httpd = ThreadingHTTPServer(("127.0.0.1", 0), StandaloneInspectorHandler)
        cls.standalone_port = cls.standalone_httpd.server_address[1]
        cls.standalone_base_url = f"http://127.0.0.1:{cls.standalone_port}"
        cls.standalone_thread = threading.Thread(
            target=cls.standalone_httpd.serve_forever, daemon=True
        )
        cls.standalone_thread.start()

        cls.pw = sync_playwright().start()
        cls.browser = _launch_chromium(cls.pw)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.pw.stop()
        cls.standalone_httpd.shutdown()
        cls.standalone_httpd.server_close()
        cls.standalone_thread.join(timeout=3)
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    def _new_tracked_page(self, width: int, height: int):
        context = self.browser.new_context(
            viewport={"width": width, "height": height},
            accept_downloads=True,
            permissions=["clipboard-read", "clipboard-write"],
        )
        page = context.new_page()
        console_errors: list[str] = []
        page_errors: list[str] = []
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))
        return context, page, console_errors, page_errors

    def _assert_no_horizontal_overflow(
        self, page, label: str, *, allow_table_scroll: bool = False
    ) -> None:
        metrics = page.evaluate(
            """(allowTableScroll) => {
                const root = document.documentElement;
                const bars = [...document.querySelectorAll(
                    '.header-badges, nav.workbench-nav, .top-actions, .nav'
                )];
                const clipped = [];
                for (const bar of bars) {
                    const r = bar.getBoundingClientRect();
                    if (!r.width || !r.height) continue;
                    for (const el of bar.children) {
                        const b = el.getBoundingClientRect();
                        if (!b.width || !b.height) continue;
                        if (
                            b.left < Math.max(0, r.left) - 0.5 ||
                            b.right > Math.min(window.innerWidth, r.right) + 0.5 ||
                            el.scrollWidth > el.clientWidth + 1
                        ) {
                            clipped.push(el.id || el.className || el.tagName);
                        }
                    }
                }
                const internalOverflow = [];
                const boxes = allowTableScroll
                    ? [...bars, ...document.querySelectorAll('.slide')]
                    : [...bars, ...document.querySelectorAll('.slide, .table-wrap')];
                for (const box of boxes) {
                    const r = box.getBoundingClientRect();
                    if (!r.width || !r.height) continue;
                    const diff = box.scrollWidth - box.clientWidth;
                    if (diff > 1) {
                        internalOverflow.push({
                            id: box.id || box.className || box.tagName,
                            diff,
                        });
                    }
                }
                return {
                    scrollWidth: root.scrollWidth,
                    clientWidth: root.clientWidth,
                    innerWidth: window.innerWidth,
                    clipped,
                    internalOverflow,
                };
            }""",
            allow_table_scroll,
        )
        self.assertLessEqual(
            metrics["scrollWidth"],
            metrics["innerWidth"],
            f"Horizontal overflow detected on {label}: {metrics}",
        )
        self.assertEqual(
            metrics["clipped"],
            [],
            f"Clipped header/nav controls detected on {label}: {metrics}",
        )
        self.assertEqual(
            metrics["internalOverflow"],
            [],
            f"Internal container horizontal overflow detected on {label}: {metrics}",
        )

    def _assert_editor_lines_fit(self, page, label: str, *, require_in_view: bool = True) -> None:
        """The source editor keeps whole lines and a visible scrollbar inside the first screen."""
        metrics = page.locator("#code").evaluate(
            """el => {
                const box = el.getBoundingClientRect();
                const cs = getComputedStyle(el);
                const line = parseFloat(cs.lineHeight);
                const padTop = parseFloat(cs.paddingTop);
                const padBot = parseFloat(cs.paddingBottom);
                const inner = el.clientHeight - padTop - padBot;
                return {
                    bottom: box.bottom,
                    vh: window.innerHeight,
                    overflowY: cs.overflowY,
                    scrollH: el.scrollHeight,
                    clientH: el.clientHeight,
                    gutter: el.offsetWidth - el.clientWidth,
                    remainder: inner % line,
                };
            }"""
        )
        if require_in_view:
            self.assertLessEqual(
                metrics["bottom"],
                metrics["vh"] + 0.5,
                f"{label} editor extends below the viewport: {metrics}",
            )
        self.assertGreater(metrics["scrollH"], metrics["clientH"] + 1, f"{label} editor does not scroll: {metrics}")
        self.assertGreaterEqual(metrics["gutter"], 8, f"{label} scrollbar gutter missing: {metrics}")
        self.assertLess(metrics["remainder"], 0.6, f"{label} last editor line is clipped: {metrics}")
        self.assertEqual(metrics["overflowY"], "scroll", label)

    def _assert_rules_drawer_complete(
        self, page, label: str, width: int, proof_filename: str
    ) -> None:
        page.click("#rulesCatalogBadge")
        page.wait_for_selector("#rulesDrawer:not(.hidden)")
        drawer_text = page.locator("#rulesCatalogGrid").inner_text()
        self.assertNotIn("`", drawer_text, f"Raw backtick in rules drawer ({label})")

        rule_ids = [
            txt.split()[0]
            for txt in page.locator("#rulesCatalogGrid .rule-id").all_text_contents()
        ]
        self.assertCountEqual(
            rule_ids,
            [f"SOL-{i:03d}" for i in range(1, 14)],
            f"Expected all 13 rules in #rulesDrawer ({label})",
        )

        card_metrics = page.evaluate(
            """() => {
                const cards = [...document.querySelectorAll('#rulesCatalogGrid .rule-item')];
                const boxes = cards.map(c => {
                    const r = c.getBoundingClientRect();
                    return {
                        id: (c.querySelector('.rule-id')?.textContent || '').trim().split(/\\s+/)[0],
                        left: r.left,
                        top: r.top,
                        right: r.right,
                        bottom: r.bottom,
                        clipped: c.scrollWidth > c.clientWidth + 1,
                    };
                });
                const overlaps = [];
                for (let i = 0; i < boxes.length; i++) {
                    for (let j = i + 1; j < boxes.length; j++) {
                        const a = boxes[i], b = boxes[j];
                        if (
                            a.left < b.right - 1 &&
                            a.right > b.left + 1 &&
                            a.top < b.bottom - 1 &&
                            a.bottom > b.top + 1
                        ) {
                            overlaps.push([a.id, b.id]);
                        }
                    }
                }
                const internalClip = [...document.querySelectorAll('#rulesDrawer, #rulesDrawer *')]
                    .filter(el => el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1)
                    .map(el => el.id || el.className || el.tagName);
                return { boxes, overlaps, internalClip };
            }"""
        )
        self.assertEqual(card_metrics["overlaps"], [], f"Overlapping rule cards ({label}): {card_metrics}")
        self.assertEqual(card_metrics["internalClip"], [], f"Clipped text in rules drawer ({label}): {card_metrics}")
        for box in card_metrics["boxes"]:
            self.assertGreaterEqual(box["left"], -0.5, f"Rule card clipped left ({label}): {box}")
            self.assertLessEqual(box["right"], width + 1, f"Rule card clipped right ({label}): {box}")

        self._assert_no_horizontal_overflow(page, label)

        proof_dir = os.environ.get("SOLGUARD_RULES_PROOF")
        if proof_dir:
            out_dir = pathlib.Path(proof_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            page.evaluate("window.scrollTo({top: 0, left: 0, behavior: 'instant'})")
            bottom = page.locator("#rulesDrawer").evaluate(
                "el => Math.ceil(el.getBoundingClientRect().bottom)"
            )
            page.screenshot(
                path=out_dir / proof_filename,
                animations="disabled",
                full_page=True,
                clip={"x": 0, "y": 0, "width": width, "height": bottom + 8},
            )

        committed_png = ROOT / "screenshots" / proof_filename
        self.assertTrue(committed_png.is_file(), f"Missing committed rules drawer PNG: {committed_png}")
        self.assertTrue(
            committed_png.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"),
            f"Invalid PNG header in {committed_png}",
        )

        page.get_by_role("button", name="Close Catalog").click()
        page.wait_for_selector("#rulesDrawer.hidden", state="attached")
        self.assertFalse(page.locator("#rulesDrawer").is_visible())

    def _post_markdown(self, payload: dict):
        req = urllib.request.Request(
            f"{self.base_url}/api/export-markdown",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read().decode("utf-8")

    def test_export_markdown_api_single_multifile_and_validation(self):
        status, headers, md = self._post_markdown(
            {"filename": "vulnerable_vault.rs", "source": SAMPLE_VULNERABLE_VAULT}
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            headers.get("Content-Type"), "text/markdown; charset=utf-8"
        )
        self.assertIn("vulnerable_vault-audit-report.md", headers.get("Content-Disposition", ""))
        self.assertIn("# SolGuard Security Audit Report", md)
        self.assertIn("## Rule Summary Table", md)
        self.assertIn("## Line-by-Line Remediation", md)
        self.assertIn("SOL-001", md)
        self.assertIn("SOL-006", md)
        self.assertIn("vulnerable_vault.rs:", md)

        status_mf, headers_mf, md_mf = self._post_markdown({"files": SAMPLE_TOKEN2022_MULTIFILE})
        self.assertEqual(status_mf, 200)
        self.assertEqual(
            headers_mf.get("Content-Type"), "text/markdown; charset=utf-8"
        )
        self.assertIn("programs/t2022_vault/src/accounts.rs", md_mf)
        self.assertIn("programs/t2022_vault/src/instructions.rs", md_mf)
        self.assertIn("SOL-008", md_mf)
        self.assertIn("SOL-009", md_mf)
        self.assertIn("SOL-010", md_mf)

        status_sec, _, md_sec = self._post_markdown(
            {"filename": "secure_vault.rs", "source": SAMPLE_SECURE_VAULT}
        )
        self.assertEqual(status_sec, 200)
        self.assertIn("**100/100**", md_sec)
        self.assertIn("**A+**", md_sec)
        self.assertIn("0 findings", md_sec)

        status_bad, _, body_bad = self._post_markdown({})
        self.assertEqual(status_bad, 400)
        self.assertFalse(json.loads(body_bad)["ok"])

        status_empty_files, _, _ = self._post_markdown({"files": []})
        self.assertEqual(status_empty_files, 400)

    def test_desktop_1440x900_samples_audit_markdown_export_and_tabs(self):
        context, page, console_errors, page_errors = self._new_tracked_page(1440, 900)
        try:
            page.goto(self.base_url, wait_until="networkidle")
            page.wait_for_selector("#findingsList .finding")

            # Studio v2.0.1 title + Pitch Deck nav link visible in Studio header
            self.assertIn("SolGuard Studio v2.0.1", page.locator("header h1").inner_text())
            pitch_link = page.locator("#pitchDeckLink")
            self.assertTrue(pitch_link.is_visible())
            self.assertEqual(pitch_link.get_attribute("href"), "/pitch")
            self.assertIn("Pitch Deck", pitch_link.inner_text())

            # Initial Vulnerable Vault state (auto-loaded, zero raw backticks, zero code/type clipping)
            score_text = page.locator("#scoreNum").inner_text().strip()
            self.assertLess(int(score_text), 50)
            findings_text = page.locator("#findingsList").inner_text()
            for rid in ("SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-006"):
                self.assertIn(rid, findings_text)
            self.assertNotIn("`", findings_text)
            # SOL-003 line-14 Rust Fix Diff must use built-in ProgramError::ArithmeticOverflow (never undeclared ErrorCode::MathOverflow)
            sol003_card = page.locator(
                '#findingsList .finding[data-rule="SOL-003"]',
                has_text="vulnerable_vault.rs:14",
            ).first
            sol003_card.get_by_role("button", name="Rust Fix Diff").click()
            sol003_diff = sol003_card.locator(".diff-panel").inner_text()
            self.assertIn("anchor_lang::prelude::ProgramError::ArithmeticOverflow", sol003_diff)
            self.assertNotIn("ErrorCode::MathOverflow", sol003_diff)
            clipped_code = page.locator("#code, .graph-field > span:first-child").evaluate_all(
                "xs => xs.filter(x => x.scrollWidth > x.clientWidth + 1).length"
            )
            self.assertEqual(clipped_code, 0, "Code or Account-Constraint type truncated on 1440x900")
            if "Offline" in page.locator("#gpuStatusPill").inner_text():
                self.assertTrue(page.locator('[id^="gpubtn_"]').first.is_disabled())
                page.locator("#findingsList .gpu-help").first.click()
                self.assertIn("offline", page.locator("#offline_aud_0").inner_text().lower())
            self.assertTrue(page.locator("#sourceHint").is_visible())
            self._assert_editor_lines_fit(page, "1440x900")

            # Rule catalog drawer must render all 13 rules without backticks, clipping, or overlap
            self._assert_rules_drawer_complete(
                page, "1440x900 rules-drawer-open", 1440, "studio-rules-1440x900.png"
            )
            self._assert_no_horizontal_overflow(page, "1440x900 vulnerable")

            # Click Token-2022 Vuln sample & trigger Markdown export download
            page.click("#btnLoadToken2022")
            page.wait_for_function(
                "() => document.getElementById('findingsList').innerText.includes('SOL-008')"
            )
            t22_text = page.locator("#findingsList").inner_text()
            for rid in ("SOL-008", "SOL-009", "SOL-010"):
                self.assertIn(rid, t22_text)

            with tempfile.TemporaryDirectory() as tmpdir:
                with page.expect_download() as dl_info:
                    page.click("#btnExportMarkdown")
                dl = dl_info.value
                self.assertTrue(dl.suggested_filename.endswith(".md"))
                out_path = pathlib.Path(tmpdir) / dl.suggested_filename
                dl.save_as(str(out_path))
                md_body = out_path.read_text(encoding="utf-8")
                self.assertIn("# SolGuard Security Audit Report", md_body)
                self.assertIn("## Rule Summary Table", md_body)
                self.assertIn("## Line-by-Line Remediation", md_body)
                self.assertIn("SOL-008", md_body)
                self.assertIn("SOL-009", md_body)
                self.assertIn("SOL-010", md_body)
                self.assertTrue(page.locator("#exportStatus").is_visible())
                self.assertIn("Exported ", page.locator("#exportStatus").inner_text())

                # Multi-File Project sample + Markdown export
                page.click("#btnLoadMultiFile")
                page.wait_for_selector("#fileTabsBar .file-tab")
                page.wait_for_function(
                    "() => document.getElementById('sevCounts').innerText.includes('MULTI-FILE: 2 FILES')"
                )
                with page.expect_download() as dl_mf_info:
                    page.click("#btnExportMarkdown")
                dl_mf = dl_mf_info.value
                mf_path = pathlib.Path(tmpdir) / dl_mf.suggested_filename
                dl_mf.save_as(str(mf_path))
                mf_md = mf_path.read_text(encoding="utf-8")
                self.assertIn("programs/t2022_vault/src/accounts.rs", mf_md)
                self.assertIn("programs/t2022_vault/src/instructions.rs", mf_md)

                # Hardened Vault sample -> 100/100 Grade A+ + Markdown export
                page.click("#btnLoadSec")
                page.wait_for_function(
                    "() => document.getElementById('scoreNum').innerText.trim() === '100'"
                )
                self.assertIn("GRADE A+", page.locator("#scoreGrade").inner_text().upper())
                self.assertIn("ALL 13 ANCHOR GATES PASSED", page.locator("#sevCounts").inner_text())
                with page.expect_download() as dl_sec_info:
                    page.click("#btnExportMarkdown")
                dl_sec = dl_sec_info.value
                sec_path = pathlib.Path(tmpdir) / dl_sec.suggested_filename
                dl_sec.save_as(str(sec_path))
                sec_md = sec_path.read_text(encoding="utf-8")
                self.assertIn("**100/100**", sec_md)
                self.assertIn("**A+**", sec_md)

            # Re-click Vulnerable Vault + explicit Run Static Audit button
            page.click("#btnLoadVuln")
            page.click("#btnRunAudit")
            page.wait_for_function(
                "() => document.getElementById('findingsList').innerText.includes('SOL-001')"
            )
            self._assert_no_horizontal_overflow(page, "1440x900 post-audit")

            # Verify Tab 2 (Live GitHub Repo Auditor) mounts cleanly with explicit labels and engine pill sync
            page.click("#tabBtnGithub")
            page.wait_for_selector("#panel-github:not(.hidden)")
            page.wait_for_selector("#ghPresetBtns button")
            for field_id in ("ghUrl", "ghSubdir", "ghBranch", "ghEngine"):
                lbl = page.locator(f'label[for="{field_id}"]')
                self.assertTrue(lbl.is_visible(), f"Missing visible label for #{field_id}")
            if page.locator("#engBtnRust").is_enabled():
                self.assertEqual(page.locator("#ghEngine").input_value(), "rust-syn")
                self.assertIn("Active: Rust syn 2.0 AST", page.locator("#rustEnginePill").inner_text())
                page.select_option("#ghEngine", "python")
                self.assertIn("Active: Python stdlib", page.locator("#rustEnginePill").inner_text())
                page.select_option("#ghEngine", "rust-syn")
                self.assertIn("Active: Rust syn 2.0 AST", page.locator("#rustEnginePill").inner_text())
            self._assert_no_horizontal_overflow(page, "1440x900 tab-github")

            # Verify Tab 3 (Head-to-Head Benchmarks): Radar above X-Ray, Sentinel *, Clippy 0/92, filters
            page.click("#tabBtnBenchmark")
            page.wait_for_selector("#panel-benchmark:not(.hidden)")
            page.wait_for_selector("#benchToolsTableWrap table")
            bench_txt = page.locator("#benchToolsTableWrap").inner_text()
            self.assertLess(
                bench_txt.index("Auditware Radar"),
                bench_txt.index("Sec3 X-Ray"),
                "Tab 3 benchmark table must rank Auditware Radar (74.7%) above Sec3 X-Ray (64.5%)",
            )
            self.assertIn("81/81*", bench_txt)
            self.assertIn("92/92*", bench_txt)
            self.assertIn("IDL 0.30", bench_txt)
            self.assertIn("0/81", bench_txt)
            self.assertIn("(failed)", bench_txt)
            self.assertIn("Blocked", bench_txt)
            page.select_option("#benchSliceSel", "sealevel_attacks_all")
            sealevel_kpi = page.locator("#benchKpiGrid").inner_text()
            self.assertIn("35 cases", sealevel_kpi)
            self.assertIn("96.3% (TP=13, FP=1)", sealevel_kpi)
            self.assertIn("35/35*", page.locator("#benchToolsTableWrap").inner_text())
            page.select_option("#benchSliceSel", "in_scope_idiomatic")
            dx_tbl_txt = page.locator("#benchDxTableWrap").inner_text()
            self.assertNotIn("`", dx_tbl_txt)
            self.assertIn("0* findings", dx_tbl_txt)
            # Interactive Case Matrix filters
            page.select_option("#caseSuiteFilter", "sealevel_attacks")
            self.assertIn("35 / 92", page.locator("#caseCountLabel").inner_text())
            page.fill("#caseSearch", "signer")
            self.assertNotEqual(page.locator("#caseCountLabel").inner_text().strip(), "35 / 92")
            page.fill("#caseSearch", "")
            page.select_option("#caseSuiteFilter", "all")
            self.assertIn("92 / 92", page.locator("#caseCountLabel").inner_text())
            self.assertIn("orca-so/whirlpools", page.locator("#realWorldTableWrap").inner_text())
            self._assert_no_horizontal_overflow(page, "1440x900 tab-benchmark")

            # Verify Tab 4 (Live RPC Inspector) mounts cleanly without breaking layout or DOM
            page.click("#tabBtnRpc")
            page.wait_for_selector("#panel-rpc:not(.hidden)")
            page.wait_for_selector("#rpcAddr")
            page.wait_for_selector("#btnInspectRpc")
            page.wait_for_selector("#presetBtns button")
            page.wait_for_function(
                "() => { const t = document.getElementById('rpcSummary').innerText.trim(); "
                "return t.length > 0 && !t.includes('Querying Solana Mainnet-Beta'); }",
                timeout=15000,
            )
            self.assertNotIn("`", page.locator("#rpcChecks").inner_text())
            self._assert_no_horizontal_overflow(page, "1440x900 tab-rpc")

            # Verify Tab 5 (DX, VS Code .vsix & Live Tests): Copy buttons, cliDir docs, unbroken flags, live unittest OK
            page.click("#tabBtnTests")
            page.wait_for_selector("#panel-tests:not(.hidden)")
            vsix_card = page.locator("#panel-tests .card").first.inner_text()
            self.assertIn("solguard.cliDir", vsix_card)
            self.assertIn("Python 3.11+", vsix_card)
            self.assertNotIn("If the status stays at Ready, save the file.", vsix_card)
            copy_btns = page.locator("#panel-tests .copy-command")
            self.assertEqual(copy_btns.count(), 7)
            page.locator("#cliTrial + .copy-command").click()
            copied_cli = page.evaluate("navigator.clipboard.readText()")
            self.assertIn("cargo build --release", copied_cli)
            self.assertIn("--engine rust-syn", copied_cli)
            self.assertIn("--fail-on high", copied_cli)
            self.assertNotIn("install-pre-commit", copied_cli)
            page.click("#optionalHook summary")
            self.assertIn("install-pre-commit", page.locator("#optionalHook").inner_text())
            page.locator("#optionalHook .copy-command").click()
            self.assertEqual(
                page.evaluate("navigator.clipboard.readText()").strip(),
                "bash scripts/install-pre-commit.sh",
            )
            page.click("#optionalHook summary")
            self.assertEqual(
                page.eval_on_selector("#panel-tests .cmd-box", "el => getComputedStyle(el).whiteSpace"),
                "pre",
            )
            self.assertEqual(
                page.locator("#btnDownloadVsix").get_attribute("href"),
                "/downloads/solguard-vscode-2.0.0.vsix",
            )
            page.wait_for_function(
                "() => { const t = document.getElementById('testOutput').innerText; "
                "return t.includes('Ran ') && t.includes('OK'); }",
                timeout=20000,
            )
            self._assert_no_horizontal_overflow(page, "1440x900 tab-dx")

            page.click("#tabBtnAudit")
            page.wait_for_selector("#panel-audit:not(.hidden)")

            self.assertEqual(console_errors, [], f"Console errors: {console_errors}")
            self.assertEqual(page_errors, [], f"Uncaught page errors: {page_errors}")
        finally:
            context.close()

    def test_mobile_390x844_zero_horizontal_overflow_and_findings(self):
        context, page, console_errors, page_errors = self._new_tracked_page(390, 844)
        try:
            page.goto(self.base_url, wait_until="networkidle")
            page.wait_for_selector("#findingsList .finding")
            self.assertTrue(page.locator("#pitchDeckLink").is_visible())
            self._assert_editor_lines_fit(page, "390x844", require_in_view=False)
            self._assert_no_horizontal_overflow(page, "390x844 initial vulnerable")

            # Open 13-rule catalog drawer on mobile and check all 13 rules, overflow, and saved PNG
            self._assert_rules_drawer_complete(
                page, "390x844 rules-drawer-open", 390, "studio-rules-390x844.png"
            )

            # Cycle Token-2022 -> Hardened Vault -> Vulnerable Vault on mobile
            page.click("#btnLoadToken2022")
            page.wait_for_function(
                "() => document.getElementById('findingsList').innerText.includes('SOL-008')"
            )
            self._assert_no_horizontal_overflow(page, "390x844 token2022")

            page.click("#btnLoadSec")
            page.wait_for_function(
                "() => document.getElementById('scoreNum').innerText.trim() === '100'"
            )
            self._assert_no_horizontal_overflow(page, "390x844 hardened")

            page.click("#btnLoadVuln")
            page.wait_for_function(
                "() => document.getElementById('findingsList').innerText.includes('SOL-001')"
            )
            self._assert_no_horizontal_overflow(page, "390x844 vulnerable-reloaded")

            # Verify Tabs 2, 3, 4, 5 on mobile 390x844 keep 0px page overflow and unclipped chrome
            page.click("#tabBtnGithub")
            page.wait_for_selector("#panel-github:not(.hidden)")
            if page.locator("#engBtnRust").is_enabled():
                self.assertIn("Active: Rust syn 2.0 AST", page.locator("#rustEnginePill").inner_text())
            self._assert_no_horizontal_overflow(page, "390x844 tab-github")

            page.click("#tabBtnBenchmark")
            page.wait_for_selector("#panel-benchmark:not(.hidden)")
            page.wait_for_selector("#benchToolsTableWrap table")
            self._assert_no_horizontal_overflow(
                page, "390x844 tab-benchmark", allow_table_scroll=True
            )

            page.click("#tabBtnRpc")
            page.wait_for_selector("#panel-rpc:not(.hidden)")
            page.wait_for_function(
                "() => { const t = document.getElementById('rpcSummary').innerText.trim(); "
                "return t.length > 0 && !t.includes('Querying Solana Mainnet-Beta'); }",
                timeout=15000,
            )
            self._assert_no_horizontal_overflow(page, "390x844 tab-rpc")

            page.click("#tabBtnTests")
            page.wait_for_selector("#panel-tests:not(.hidden)")
            self._assert_no_horizontal_overflow(page, "390x844 tab-dx")

            self.assertEqual(console_errors, [], f"Console errors: {console_errors}")
            self.assertEqual(page_errors, [], f"Uncaught page errors: {page_errors}")
        finally:
            context.close()

    def test_pitch_deck_desktop_and_mobile_zero_errors_and_three_criteria(self):
        for width, height in ((1440, 900), (390, 844)):
            label = f"{width}x{height}"
            context, page, console_errors, page_errors = self._new_tracked_page(width, height)
            try:
                page.goto(self.base_url, wait_until="networkidle")
                with page.expect_navigation(wait_until="networkidle"):
                    page.click("#pitchDeckLink")
                self.assertTrue(page.url.endswith("/pitch"), f"Unexpected URL on {label}: {page.url}")

                self.assertTrue(page.locator("#deckStudioLink").is_visible())
                self.assertEqual(page.locator("#deckStudioLink").get_attribute("href"), "/")
                self.assertTrue(page.locator("#deckInspectorLink").is_visible())
                self.assertEqual(page.locator("#deckInspectorLink").get_attribute("href"), "/inspector")
                self.assertEqual(page.locator("#counter").inner_text().strip(), "1 / 7")

                # Every top action and slide jump pill must remain unclipped within viewport
                for sel in (
                    "#deckStudioLink",
                    "#deckInspectorLink",
                    "#deckVsixLink",
                    "#deckGithubLink",
                    "#btnToggleMode",
                ):
                    box = page.locator(sel).bounding_box()
                    self.assertIsNotNone(box, f"Missing bounding box for {sel} on {label}")
                    self.assertGreaterEqual(box["x"], -0.5, f"{sel} clipped left on {label}: {box}")
                    self.assertLessEqual(
                        box["x"] + box["width"],
                        width + 1,
                        f"{sel} clipped right on {label}: {box}",
                    )
                for pill_idx in range(page.locator(".slide-pill").count()):
                    pbox = page.locator(".slide-pill").nth(pill_idx).bounding_box()
                    self.assertIsNotNone(pbox)
                    self.assertLessEqual(
                        pbox["x"] + pbox["width"],
                        width + 1,
                        f"slide-pill {pill_idx + 1} clipped right on {label}: {pbox}",
                    )

                slide_texts: list[str] = []
                total_slides = page.locator(".slide").count()
                self.assertEqual(total_slides, 7)

                for idx in range(total_slides):
                    self.assertEqual(
                        page.locator("#counter").inner_text().strip(),
                        f"{idx + 1} / {total_slides}",
                    )
                    self._assert_no_horizontal_overflow(page, f"/pitch {label} slide-{idx + 1}")
                    slide_texts.append(page.locator(".slide.active").inner_text())
                    if idx + 1 < total_slides:
                        page.click("#btnNext")

                # Step back cleanly and test All Slides continuous scroll view
                page.click("#btnPrev")
                self.assertEqual(page.locator("#counter").inner_text().strip(), "6 / 7")
                page.click("#btnToggleMode")
                self.assertEqual(page.locator("#counter").inner_text().strip(), "7 slides")
                nav_pos = page.evaluate(
                    "() => ({ navPos: getComputedStyle(document.querySelector('.nav')).position, "
                    "topPos: getComputedStyle(document.querySelector('.topbar')).position })"
                )
                self.assertEqual(nav_pos["navPos"], "sticky", f"All Slides nav must be sticky on {label}")
                self.assertEqual(nav_pos["topPos"], "sticky", f"All Slides topbar must be sticky on {label}")
                self._assert_no_horizontal_overflow(page, f"/pitch {label} scroll-mode")
                page.click("#btnToggleMode")
                self.assertEqual(page.locator("#counter").inner_text().strip(), "6 / 7")

                # Verify all 3 Country Lead / Demo Day criteria are present with verified metrics
                full_deck_text = "\n".join(slide_texts).lower()
                for token in (
                    "problem & solution",
                    "syn 2.0",
                    "13",
                    "100.0%",
                    "96.3%",
                    "auditware radar",
                    "37.9x",
                    "market size & go-to-market",
                    "1,576",
                    "9,000",
                    "7,625",
                    "8,933,158",
                    "colosseum",
                    "electric capital",
                    "crates.io",
                    "github actions",
                    ".vsix",
                    "auto mode finds solguard-ast on path",
                    "python 3.11+",
                    "founder fit",
                    "cargo clippy",
                    "0/92",
                    "idl 0.30",
                    "bash verify.sh",
                ):
                    self.assertIn(token, full_deck_text, f"Missing '{token}' on /pitch ({label})")

                # Slide 7 copies the Python quickstart, separate from the full gate.
                page.click(".slide-pill:nth-child(7)")
                self.assertEqual(page.locator("#counter").inner_text().strip(), "7 / 7")
                page.click("#copyCommand")
                self.assertEqual(
                    page.evaluate("navigator.clipboard.readText()"),
                    page.locator(".cmd-strip").inner_text(),
                )

                self.assertEqual(console_errors, [], f"/pitch console errors ({label}): {console_errors}")
                self.assertEqual(page_errors, [], f"/pitch page errors ({label}): {page_errors}")
            finally:
                context.close()

    def test_inspector_desktop_and_mobile_pitch_nav_and_zero_overflow(self):
        for server_name, base_url in (
            ("studio", self.base_url),
            ("standalone", self.standalone_base_url),
        ):
            for width, height in ((1440, 900), (390, 844)):
                label = f"{server_name}:{width}x{height}"
                context, page, console_errors, page_errors = self._new_tracked_page(width, height)
                try:
                    resp = page.goto(f"{base_url}/inspector", wait_until="domcontentloaded")
                    self.assertIsNotNone(resp)
                    self.assertEqual(resp.status, 200)

                    pitch_link = page.locator("#pitchDeckLink")
                    self.assertTrue(pitch_link.is_visible())
                    self.assertEqual(pitch_link.get_attribute("href"), "/pitch")
                    self.assertIn("Pitch Deck", pitch_link.inner_text())

                    # Dark theme + v2.0.1 + Live Studio back-navigation parity across both servers
                    self.assertIn("v2.0.1", page.locator("header").inner_text())
                    studio_link = page.locator("#studioLink")
                    self.assertTrue(studio_link.is_visible())
                    expected_studio = "/" if server_name == "studio" else "https://solguard.dtmino.com/"
                    self.assertEqual(studio_link.get_attribute("href"), expected_studio)
                    bg_color = page.evaluate("() => getComputedStyle(document.body).backgroundColor")
                    self.assertEqual(bg_color, "rgb(9, 15, 24)", f"Expected dark theme on /inspector ({label})")

                    # Wait for either live RPC report or graceful offline/rate-limit status
                    page.wait_for_function(
                        "() => { const rep = document.getElementById('report'); "
                        "const msg = document.getElementById('message').innerText.trim(); "
                        "return (rep && !rep.hidden) || (msg.length > 0 && !msg.includes('Reading finalized')); }",
                        timeout=20000,
                    )
                    self._assert_no_horizontal_overflow(page, f"/inspector {label}")

                    # Verify Pitch Deck link stays within viewport and navigates cleanly to /pitch
                    box = pitch_link.bounding_box()
                    self.assertIsNotNone(box)
                    self.assertLessEqual(box["x"] + box["width"], width + 1)

                    with page.expect_navigation(wait_until="networkidle"):
                        pitch_link.click()
                    self.assertTrue(page.url.endswith("/pitch"))
                    self.assertEqual(page.locator("#counter").inner_text().strip(), "1 / 7")
                    self.assertIn("v2.0.1", page.locator("header").inner_text())
                    expected_vsix = "/downloads/solguard-vscode-2.0.0.vsix"
                    self.assertEqual(page.locator("#deckStudioLink").get_attribute("href"), expected_studio)
                    self.assertEqual(page.locator("#deckVsixLink").get_attribute("href"), expected_vsix)
                    self._assert_no_horizontal_overflow(page, f"/inspector->/pitch {label}")

                    self.assertEqual(console_errors, [], f"/inspector console errors ({label}): {console_errors}")
                    self.assertEqual(page_errors, [], f"/inspector page errors ({label}): {page_errors}")
                finally:
                    context.close()


if __name__ == "__main__":
    unittest.main()
