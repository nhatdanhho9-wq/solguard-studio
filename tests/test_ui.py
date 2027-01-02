"""Playwright regression gates for Studio (index.html) and Authority Inspector (inspector.html).

Locks Council Round 003 UI blockers #B1, #B2, #B3, #B4, #B5 (Studio), and #B10 across
desktop (1440x900) and mobile (390x844) on both server.py and inspector_server.py.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import threading
import unittest
import zipfile
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from playwright.sync_api import sync_playwright

from inspector_server import Handler as StandaloneInspectorHandler
from server import SolGuardHandler
from test_ui_playwright import _launch_chromium


PYUSD_ADDRESS = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo"
PYUSD_MINT_AUTH = "DRXA1H9SjZPyPCEeuAWpfwk8GqVW6dZsKFAtdfpFwApX"
PYUSD_SHARED_AUTH = "2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk"
TOKEN_2022_OWNER = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

BONK_ADDRESS = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"
JUP_ADDRESS = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"
JUP_UPGRADE_AUTH = "CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ"


def _mock_pyusd_payload() -> dict:
    return {
        "ok": True,
        "network": "mainnet",
        "address": PYUSD_ADDRESS,
        "kind": "Token-2022 Mint",
        "slot": 488543492,
        "latency_ms": 146,
        "supply_formatted": "684,898,841.190083",
        "decimals": 6,
        "sol_formatted": "2.078412094",
        "owner": TOKEN_2022_OWNER,
        "extensions_available": True,
        "extensions": [
            "mintCloseAuthority",
            "permanentDelegate",
            "transferFeeConfig",
            "confidentialTransferMint",
            "confidentialTransferFeeConfig",
            "transferHook",
            "metadataPointer",
            "tokenMetadata",
        ],
        "authorities": [
            {"label": "Mint authority", "group": "mint", "field": "mintAuthority", "state": "Set", "address": PYUSD_MINT_AUTH},
            {"label": "Freeze authority", "group": "mint", "field": "freezeAuthority", "state": "Set", "address": PYUSD_SHARED_AUTH},
            {"label": "Mint close authority", "group": "mintCloseAuthority", "field": "closeAuthority", "state": "Set", "address": PYUSD_SHARED_AUTH},
            {"label": "Permanent delegate", "group": "permanentDelegate", "field": "delegate", "state": "Set", "address": PYUSD_SHARED_AUTH},
            {"label": "Transfer hook settings", "group": "transferHook", "field": "authority", "state": "Set", "address": PYUSD_SHARED_AUTH},
            {"label": "Transfer hook program", "group": "transferHook", "field": "programId", "state": "Unset", "address": None},
        ],
        "checks": [
            {"status": "WARN", "title": "Mint authority active", "detail": f"Mint authority set to `{PYUSD_MINT_AUTH}`."},
        ],
    }


def _mock_bonk_payload() -> dict:
    return {
        "ok": True,
        "network": "mainnet",
        "address": BONK_ADDRESS,
        "kind": "SPL Token Mint",
        "slot": 488543454,
        "latency_ms": 124,
        "supply_formatted": "87,994,143,550,539.99672",
        "decimals": 5,
        "sol_formatted": "0.002039280",
        "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "authorities": [
            {"label": "Mint authority", "group": "mint", "field": "mintAuthority", "state": "Unset", "address": None},
            {"label": "Freeze authority", "group": "mint", "field": "freezeAuthority", "state": "Unset", "address": None},
        ],
        "checks": [
            {"status": "INFO", "title": "Mint authority", "detail": "Unset"},
            {"status": "INFO", "title": "Freeze authority", "detail": "Unset"},
        ],
    }


def _mock_jup_payload() -> dict:
    return {
        "ok": True,
        "network": "mainnet",
        "address": JUP_ADDRESS,
        "kind": "Upgradeable Program",
        "slot": 488543510,
        "latency_ms": 162,
        "sol_formatted": "0.001141440",
        "owner": "BPFLoaderUpgradeab1e11111111111111111111111",
        "program_data": "4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT",
        "program_data_slot": 488543510,
        "deployment_slot": 484256245,
        "upgrade_authority_state": "Set",
        "upgrade_authority": JUP_UPGRADE_AUTH,
        "authorities": [
            {"label": "Upgrade authority", "group": "programData", "field": "upgradeAuthority", "state": "Set", "address": JUP_UPGRADE_AUTH},
        ],
        "checks": [
            {"status": "WARN", "title": "Upgrade authority active", "detail": f"ProgramData upgradeable by `{JUP_UPGRADE_AUTH}`."},
        ],
    }


class TestStudioAndInspectorUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.studio_httpd = ThreadingHTTPServer(("127.0.0.1", 0), SolGuardHandler)
        cls.studio_url = f"http://127.0.0.1:{cls.studio_httpd.server_port}"
        cls.studio_thread = threading.Thread(target=cls.studio_httpd.serve_forever, daemon=True)
        cls.studio_thread.start()
        cls.addClassCleanup(cls.studio_thread.join, 3)
        cls.addClassCleanup(cls.studio_httpd.server_close)
        cls.addClassCleanup(cls.studio_httpd.shutdown)

        cls.standalone_httpd = ThreadingHTTPServer(("127.0.0.1", 0), StandaloneInspectorHandler)
        cls.standalone_url = f"http://127.0.0.1:{cls.standalone_httpd.server_port}"
        cls.standalone_thread = threading.Thread(target=cls.standalone_httpd.serve_forever, daemon=True)
        cls.standalone_thread.start()
        cls.addClassCleanup(cls.standalone_thread.join, 3)
        cls.addClassCleanup(cls.standalone_httpd.server_close)
        cls.addClassCleanup(cls.standalone_httpd.shutdown)

        cls.pw = sync_playwright().start()
        cls.addClassCleanup(cls.pw.stop)
        cls.browser = _launch_chromium(cls.pw)
        cls.addClassCleanup(cls.browser.close)

    def _new_page(self, width: int, height: int):
        context = self.browser.new_context(
            viewport={"width": width, "height": height},
            permissions=["clipboard-read", "clipboard-write"],
        )
        self.addCleanup(context.close)
        page = context.new_page()
        page.set_default_timeout(20000)
        errors: list[str] = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        return page, errors

    def _mock_rpc_route(self, page) -> None:
        def _handle(route):
            body = json.loads(route.request.post_data or "{}")
            addr = body.get("address", "")
            if addr == BONK_ADDRESS:
                payload = _mock_bonk_payload()
            elif addr == JUP_ADDRESS:
                payload = _mock_jup_payload()
            else:
                payload = _mock_pyusd_payload()
            route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps(payload),
            )

        page.route("**/api/inspect-rpc", _handle)

    def test_b1_b2_inspector_addresses_copy_and_vsix_link(self) -> None:
        # Both Studio and standalone Inspector serve the downloadable .vsix package directly.
        for port in (self.studio_httpd.server_port, self.standalone_httpd.server_port):
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/downloads/solguard-vscode-2.0.0.vsix")
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200, f"port={port}")
                self.assertTrue(body.startswith(b"PK"), "VSIX download must be a valid ZIP archive")
            finally:
                conn.close()

        for server_name, base_url in (
            ("studio", self.studio_url),
            ("standalone", self.standalone_url),
        ):
            for width, height in ((1440, 900), (390, 844)):
                with self.subTest(server=server_name, size=f"{width}x{height}"):
                    page, errors = self._new_page(width, height)
                    self._mock_rpc_route(page)
                    resp = page.goto(f"{base_url}/inspector", wait_until="networkidle")
                    self.assertEqual(resp.status, 200)
                    page.wait_for_selector("#report:not([hidden])")
                    page.wait_for_selector("#branches .node a")

                    # #B2: Header contains v2.0.1, Live Studio, same-host VS Code .vsix download, and Pitch Deck unclipped
                    expected_studio = "/" if server_name == "studio" else "https://solguard.dtmino.com/"
                    expected_vsix = "/downloads/solguard-vscode-2.0.0.vsix"
                    self.assertIn("v2.0.1", page.locator("header").inner_text())
                    self.assertEqual(page.locator("#studioLink").get_attribute("href"), expected_studio)
                    self.assertEqual(page.locator("#vsixLink").get_attribute("href"), expected_vsix)
                    self.assertEqual(page.locator("#pitchDeckLink").get_attribute("href"), "/pitch")
                    for sel in ("#studioLink", "#vsixLink", "#pitchDeckLink"):
                        loc = page.locator(sel)
                        self.assertTrue(loc.is_visible(), sel)
                        box = loc.bounding_box()
                        self.assertIsNotNone(box)
                        self.assertGreaterEqual(box["x"], -0.5, sel)
                        self.assertLessEqual(box["x"] + box["width"], width + 1, sel)
                        self.assertEqual(
                            loc.evaluate("el => el.scrollWidth > el.clientWidth + 1"),
                            False,
                            f"{sel} text clipped at {width}x{height}",
                        )

                    # #B1: Every 44-char Solana address is completely rendered with 0px clipping
                    addr_metrics = page.evaluate(
                        """() => {
                            const items = [...document.querySelectorAll('#account, #branches .node a, #facts a code')];
                            return items.map(el => {
                                const r = el.getBoundingClientRect();
                                return {
                                    text: el.textContent.trim(),
                                    clipped: el.scrollWidth > el.clientWidth + 1,
                                    right: r.right,
                                    innerWidth: window.innerWidth,
                                    lineCount: document.createRange ? (() => {
                                        const rg = document.createRange();
                                        rg.selectNodeContents(el);
                                        return rg.getClientRects().length;
                                    })() : 1,
                                };
                            });
                        }"""
                    )
                    texts = [m["text"] for m in addr_metrics]
                    for expected_addr in (PYUSD_ADDRESS, PYUSD_MINT_AUTH, PYUSD_SHARED_AUTH, TOKEN_2022_OWNER):
                        self.assertIn(expected_addr, texts)
                    for m in addr_metrics:
                        self.assertFalse(m["clipped"], f"Address clipped at {width}x{height}: {m}")
                        self.assertLessEqual(m["right"], width + 1, f"Address overflows viewport: {m}")

                    # Desktop authority row must not collide with the right-aligned RPC field summary
                    if width == 1440:
                        overlaps = page.evaluate(
                            """() => [...document.querySelectorAll('#branches .node')].filter(node => {
                                const row = node.querySelector('.node-addr-row');
                                const sum = node.querySelector('summary');
                                if (!row || !sum) return false;
                                return row.getBoundingClientRect().right > sum.getBoundingClientRect().left + 1;
                            }).length"""
                        )
                        self.assertEqual(overlaps, 0)

                    # Per-address copy buttons copy exact full 44-char addresses
                    copy_btns = page.locator("#branches .node .copy-addr")
                    self.assertEqual(copy_btns.count(), 2)
                    copy_btns.nth(0).click()
                    self.assertEqual(page.evaluate("navigator.clipboard.readText()"), PYUSD_MINT_AUTH)
                    self.assertEqual(copy_btns.nth(0).inner_text().strip(), "Copied")
                    copy_btns.nth(1).click()
                    self.assertEqual(page.evaluate("navigator.clipboard.readText()"), PYUSD_SHARED_AUTH)
                    page.click("#copyAccount")
                    self.assertEqual(page.evaluate("navigator.clipboard.readText()"), PYUSD_ADDRESS)

                    overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                    self.assertLessEqual(overflow, 0)
                    self.assertEqual(errors, [])

    def test_b4_tab1_presets_export_graph_chips_and_engine_pill(self) -> None:
        page, errors = self._new_page(1440, 900)
        page.goto(self.studio_url, wait_until="networkidle")
        page.wait_for_selector("#findingsList .finding")
        page.wait_for_selector("#accountGraphCards .graph-field")

        def assert_active_preset(expected_id: str) -> None:
            for bid in ("btnLoadVuln", "btnLoadSec", "btnLoadToken2022", "btnLoadMultiFile"):
                pressed = page.locator(f"#{bid}").get_attribute("aria-pressed")
                has_active = page.locator(f"#{bid}").evaluate("el => el.classList.contains('active')")
                if bid == expected_id:
                    self.assertEqual(pressed, "true", f"{bid} should be aria-pressed=true")
                    self.assertTrue(has_active, f"{bid} should have .active")
                else:
                    self.assertEqual(pressed, "false", f"{bid} should be aria-pressed=false")
                    self.assertFalse(has_active, f"{bid} should not have .active")

        def assert_export_single_line() -> None:
            head_box = page.locator("#panel-audit .report-head h2").bounding_box()
            btn_box = page.locator("#btnExportMarkdown").bounding_box()
            self.assertIsNotNone(head_box)
            self.assertIsNotNone(btn_box)
            self.assertLessEqual(
                abs(head_box["y"] - btn_box["y"]),
                10,
                f"Export Markdown Report wrapped onto second row: h2={head_box}, btn={btn_box}",
            )

        def assert_field_chips_same_row(field_names: tuple[str, ...]) -> None:
            res = page.evaluate(
                """(names) => {
                    const out = {};
                    for (const row of document.querySelectorAll('#accountGraphCards .graph-field')) {
                        const strong = row.querySelector('strong');
                        if (!strong) continue;
                        const name = strong.textContent.trim();
                        if (!names.includes(name)) continue;
                        const labelTop = strong.getBoundingClientRect().top;
                        const chips = [...row.querySelectorAll('.gf-chips .chip')];
                        out[name] = {
                            chipCount: chips.length,
                            maxDeltaY: chips.length ? Math.max(...chips.map(c => Math.abs(c.getBoundingClientRect().top - labelTop))) : 0,
                        };
                    }
                    return out;
                }""",
                list(field_names),
            )
            for name in field_names:
                self.assertIn(name, res, f"Missing Account-Constraint field {name}")
                self.assertGreater(res[name]["chipCount"], 0)
                self.assertLessEqual(
                    res[name]["maxDeltaY"],
                    8,
                    f"Chips dropped to a new line for {name}: {res[name]}",
                )

        # Default load: Python active, Vulnerable Vault highlighted, badges inline
        assert_active_preset("btnLoadVuln")
        self.assertIn("Active: Python stdlib", page.locator("#rustEnginePill").inner_text())
        assert_export_single_line()
        assert_field_chips_same_row(("token_program", "destination"))

        # Switch to Hardened Vault + Rust syn 2.0 AST
        page.click("#btnLoadSec")
        page.wait_for_function("() => document.getElementById('scoreNum').innerText.trim() === '100'")
        assert_active_preset("btnLoadSec")
        assert_field_chips_same_row(("recipient_ata",))

        if not page.locator("#engBtnRust").is_disabled():
            page.click("#engBtnRust")
            page.wait_for_function(
                "() => document.getElementById('auditMeta').innerText.includes('solguard-ast-rust-syn')"
            )
            self.assertIn("Active: Rust syn 2.0 AST", page.locator("#rustEnginePill").inner_text())
            assert_export_single_line()

        # Switch to Token-2022 Vuln and Multi-File Project
        page.click("#btnLoadToken2022")
        page.wait_for_function("() => document.getElementById('fname').innerText.includes('token2022_hook_vault.rs')")
        assert_active_preset("btnLoadToken2022")
        assert_export_single_line()
        assert_field_chips_same_row(("token_program", "recipient"))

        page.click("#btnLoadMultiFile")
        page.wait_for_selector("#fileTabsBar .file-tab")
        assert_active_preset("btnLoadMultiFile")
        assert_export_single_line()

        self.assertEqual(errors, [])

    def test_b3_b5_tab5_vsix_copy_no_socket_error_and_unclipped(self) -> None:
        for width, height in ((1440, 900), (390, 844)):
            with self.subTest(size=f"{width}x{height}"):
                page, errors = self._new_page(width, height)
                page.route(
                    "**/api/gpu-health",
                    lambda route: route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "status": "offline",
                                "ready": False,
                                "reachable": False,
                                "error": "URLError: <urlopen error [Errno 111] Connection refused>",
                            }
                        ),
                    ),
                )
                page.goto(self.studio_url, wait_until="networkidle")
                page.click("#tabBtnTests")
                page.wait_for_selector("#panel-tests:not(.hidden)")
                page.wait_for_function(
                    "() => { const t = document.getElementById('testOutput').innerText; "
                    "return t.includes('Ran ') && t.includes('OK'); }",
                    timeout=20000,
                )
                page.wait_for_function(
                    "() => !document.getElementById('gpuTelemetryBox').innerText.includes('Querying')"
                )

                # #B2/#B3/#B4: Honest open & save + Ready + VSIX install paths (Downloads, checkout, GUI) + ~/.local/bin
                vsix_card_text = page.locator("#panel-tests .card").first.inner_text()
                for token in (
                    "Problems",
                    "open & save",
                    "Ready",
                    "solguard.cliDir",
                    "Python 3.11+",
                    "~/.cargo/bin",
                    "~/.local/bin",
                    "Extensions → … → Install from VSIX",
                    "~/Downloads/solguard-vscode-2.0.0.vsix",
                    "vscode-extension/solguard-vscode-2.0.0.vsix",
                ):
                    self.assertIn(token, vsix_card_text)
                self.assertNotIn("Real-time", vsix_card_text)
                self.assertNotIn("before saving", vsix_card_text)
                for sel in ("#panel-tests .grid-3", "#panel-tests .findings"):
                    self.assertNotIn("`", page.locator(sel).inner_text(), sel)

                # #B5: Zero raw socket error leakage in GPU telemetry box
                gpu_box_text = page.locator("#gpuTelemetryBox").inner_text()
                for leaked in ("Errno", "Connection refused", "URLError", "urlopen", "127.0.0.1"):
                    self.assertNotIn(leaked, gpu_box_text, f"Raw socket leak in GPU box: {gpu_box_text}")

                # #B5: Zero right-edge clipping in VS Code cmd, CLI cmds, GPU box, and unittest pre.term
                clip_check = page.evaluate(
                    """() => {
                        const els = [...document.querySelectorAll('#panel-tests .cmd-box, #testOutput')];
                        return els.map(el => ({
                            id: el.id || el.textContent.trim().slice(0, 28),
                            whiteSpace: getComputedStyle(el).whiteSpace,
                            scrollWidth: el.scrollWidth,
                            clientWidth: el.clientWidth,
                            diff: el.scrollWidth - el.clientWidth,
                        }));
                    }"""
                )
                self.assertEqual(len(clip_check), 4)
                for item in clip_check:
                    self.assertEqual(item["whiteSpace"], "pre", item)
                    self.assertLessEqual(item["diff"], 1, f"Tab 5 box clipped at {width}x{height}: {item}")

                # Expand all 3 optional CLI details and verify all 7 Copy buttons work cleanly (#B2/#B4)
                for summary in page.locator("#panel-tests details summary").all():
                    summary.click()
                broken = page.locator("#panel-tests details code, #panel-tests details samp").evaluate_all(
                    r"""blocks => blocks.flatMap(block => {
                        const split = [];
                        const walker = document.createTreeWalker(block, NodeFilter.SHOW_TEXT);
                        while (walker.nextNode()) {
                            const node = walker.currentNode;
                            for (const m of node.data.matchAll(/--[\w=-]+/g)) {
                                const range = document.createRange();
                                range.setStart(node, m.index);
                                range.setEnd(node, m.index + m[0].length);
                                if (range.getClientRects().length > 1) split.push(m[0]);
                            }
                        }
                        return split;
                    })""")
                self.assertEqual(broken, [], "Command flags must stay on one line")
                copy_btns = page.locator("#panel-tests .copy-command")
                self.assertEqual(copy_btns.count(), 7)
                expected_snippets = [
                    "~/Downloads/solguard-vscode-2.0.0.vsix",
                    "code --install-extension vscode-extension/solguard-vscode-2.0.0.vsix",
                    "python3 solguard_cli.py rules",
                    "cargo build --release",
                    "--format sarif --output solguard.sarif",
                    "bash scripts/install-pre-commit.sh",
                    "pr_comment_bot.py --base-ref HEAD~1 --dry-run",
                ]
                for idx, snippet in enumerate(expected_snippets):
                    copy_btns.nth(idx).click()
                    copied = page.evaluate("navigator.clipboard.readText()").strip()
                    self.assertIn(snippet, copied, f"Copy button #{idx} mismatch: {copied!r}")
                    if idx == 3:
                        self.assertIn("--engine rust-syn", copied)
                        self.assertIn("--fail-on high", copied)
                        self.assertNotIn("install-pre-commit", copied)

                overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                self.assertLessEqual(overflow, 0)
                self.assertEqual(errors, [])

    def test_b5_tab3_mobile_dropdown_and_benchmark_columns_visible(self) -> None:
        page, errors = self._new_page(390, 844)
        page.goto(self.studio_url, wait_until="networkidle")
        page.click("#tabBtnBenchmark")
        page.wait_for_selector("#panel-benchmark:not(.hidden)")
        page.wait_for_selector("#benchToolsTableWrap table tbody tr")
        page.wait_for_selector("#caseMatrixWrap table tbody tr")

        # Dataset Slice dropdown fits inside 390px without clipping text or arrow
        sel_metrics = page.evaluate(
            """() => {
                const s = document.getElementById('benchSliceSel');
                const r = s.getBoundingClientRect();
                const cs = getComputedStyle(s);
                const canvas = document.createElement('canvas');
                const ctx = canvas.getContext('2d');
                ctx.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
                const optWidths = [...s.options].map(o => ({
                    text: o.textContent.trim(),
                    textPx: ctx.measureText(o.textContent.trim()).width,
                }));
                const usableWidth = r.width - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
                return { right: r.right, usableWidth, optWidths };
            }"""
        )
        self.assertLessEqual(sel_metrics["right"], 390 + 1)
        for opt in sel_metrics["optWidths"]:
            self.assertLessEqual(
                opt["textPx"],
                sel_metrics["usableWidth"] + 2,
                f"Dataset Slice option too wide for mobile select: {opt} vs {sel_metrics['usableWidth']}",
            )

        # Head-to-Head, DX, and Real-World tables render all metrics inside 390px without clipping
        for wrap_id in ("#benchToolsTableWrap", "#benchDxTableWrap", "#realWorldTableWrap"):
            diff = page.eval_on_selector(wrap_id, "el => el.scrollWidth - el.clientWidth")
            self.assertLessEqual(diff, 1, f"{wrap_id} overflowed horizontally on 390x844 (diff={diff})")

        # Precision, Recall, F1 Score, 92-Case Total, and Median/Case are visible inside 390px
        first_row_cells = page.evaluate(
            """() => [...document.querySelectorAll('#benchToolsTableWrap tbody tr:first-child td')].map(td => ({
                label: td.getAttribute('data-label'),
                text: td.innerText.trim(),
                width: td.getBoundingClientRect().width,
                right: td.getBoundingClientRect().right,
            }))"""
        )
        by_label = {c["label"]: c for c in first_row_cells}
        for col in ("Runnable", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1 Score", "92-Case Total", "Median/Case"):
            self.assertIn(col, by_label, f"Missing column {col}")
            self.assertGreater(by_label[col]["width"], 0)
            self.assertLessEqual(by_label[col]["right"], 390 + 1, f"Column {col} clipped on mobile: {by_label[col]}")

        # Changing slice still updates metrics cleanly
        page.select_option("#benchSliceSel", "sealevel_attacks_all")
        self.assertIn("96.3%", page.locator("#benchToolsTableWrap").inner_text())

        # Case Matrix shows explicit horizontal scroll cue on mobile
        self.assertTrue(page.locator("#caseMatrixScrollCue").is_visible())

        overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        self.assertLessEqual(overflow, 0)
        self.assertEqual(errors, [])

    def test_b10_tab4_rpc_bonk_and_jupiter_single_line_desktop(self) -> None:
        page, errors = self._new_page(1440, 900)
        self._mock_rpc_route(page)
        page.goto(self.studio_url, wait_until="networkidle")
        page.click("#tabBtnRpc")
        page.wait_for_selector("#panel-rpc:not(.hidden)")
        page.wait_for_function(
            f"() => document.getElementById('rpcSummary').innerText.includes('{BONK_ADDRESS}')"
        )

        def assert_single_line_addresses(expected_addrs: tuple[str, ...]) -> None:
            metrics = page.evaluate(
                """() => [...document.querySelectorAll('#rpcSummary .kv-addr .v')].map(el => {
                    const rg = document.createRange();
                    rg.selectNodeContents(el);
                    return {
                        text: el.textContent.trim(),
                        rects: rg.getClientRects().length,
                        diff: el.scrollWidth - el.clientWidth,
                    };
                })"""
            )
            found = {m["text"]: m for m in metrics}
            for addr in expected_addrs:
                self.assertIn(addr, found)
                self.assertEqual(found[addr]["rects"], 1, f"Address wrapped on 1440x900: {found[addr]}")
                self.assertLessEqual(found[addr]["diff"], 1, f"Address clipped on 1440x900: {found[addr]}")

        assert_single_line_addresses((BONK_ADDRESS,))

        # Switch to Jupiter v6: both Program Address and Upgrade Authority fit on 1 line each
        page.locator("#presetBtns button", has_text="Jupiter v6").click()
        page.wait_for_function(
            f"() => document.getElementById('rpcSummary').innerText.includes('{JUP_UPGRADE_AUTH}')"
        )
        assert_single_line_addresses((JUP_ADDRESS, JUP_UPGRADE_AUTH))
        self.assertEqual(
            page.locator("#presetBtns button", has_text="Jupiter v6").get_attribute("aria-pressed"),
            "true",
        )
        self.assertEqual(errors, [])

    def test_tab2_empty_github_url_client_validation_zero_console_errors(self) -> None:
        for width, height in ((1440, 900), (390, 844)):
            with self.subTest(size=f"{width}x{height}"):
                page, errors = self._new_page(width, height)
                page.goto(self.studio_url, wait_until="networkidle")
                page.click("#tabBtnGithub")
                page.wait_for_selector("#panel-github:not(.hidden)")
                page.fill("#ghUrl", "   ")
                page.click("#btnAuditGithub")
                page.wait_for_selector("#ghFindingsList .finding")
                self.assertIn("GitHub", page.locator("#ghFindingsList").inner_text())
                self.assertTrue(page.locator("#btnAuditGithub").is_enabled())
                self.assertEqual(errors, [], f"Empty ghUrl must not emit HTTP 400 console error: {errors}")

    def test_b3_tab2_github_engine_pill_sync_and_degraded_fallback(self) -> None:
        for width, height in ((1440, 900), (390, 844)):
            with self.subTest(mode="normal", size=f"{width}x{height}"):
                page, errors = self._new_page(width, height)
                page.goto(self.studio_url, wait_until="networkidle")
                page.wait_for_selector("#findingsList .finding")

                pill = page.locator("#rustEnginePill")
                gh_engine = page.locator("#ghEngine")
                self.assertIn("Active: Python stdlib", pill.inner_text())

                page.click("#tabBtnGithub")
                page.wait_for_selector("#panel-github:not(.hidden)")
                if page.locator("#engBtnRust").is_enabled():
                    self.assertEqual(gh_engine.input_value(), "rust-syn")
                    self.assertIn("Active: Rust syn 2.0 AST", pill.inner_text())
                    gh_engine.select_option("python")
                    self.assertIn("Active: Python stdlib", pill.inner_text())
                    gh_engine.select_option("rust-syn")
                    self.assertIn("Active: Rust syn 2.0 AST", pill.inner_text())

                    # Returning to Tab 1 restores Tab 1's active engine
                    page.click("#tabBtnAudit")
                    self.assertIn("Active: Python stdlib", pill.inner_text())

                    # Switching Tab 1 to Rust then visiting Tab 2 set to Python preserves Tab 1 Rust on return
                    page.click("#engBtnRust")
                    page.wait_for_function(
                        "() => document.getElementById('auditMeta').innerText.includes('solguard-ast-rust-syn')"
                    )
                    self.assertIn("Active: Rust syn 2.0 AST", pill.inner_text())
                    page.click("#tabBtnGithub")
                    gh_engine.select_option("python")
                    self.assertIn("Active: Python stdlib", pill.inner_text())
                    page.click("#tabBtnAudit")
                    self.assertIn("Active: Rust syn 2.0 AST", pill.inner_text())

                overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                self.assertLessEqual(overflow, 0)
                self.assertEqual(errors, [])

            with self.subTest(mode="rust_unavailable", size=f"{width}x{height}"):
                page, errors = self._new_page(width, height)
                page.route(
                    "**/api/health",
                    lambda route: route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(
                            {
                                "ok": True,
                                "rust_engine_available": False,
                                "rust_rules_count": 13,
                                "gpu_triage": {"ready": False, "status": "offline"},
                            }
                        ),
                    ),
                )
                page.goto(self.studio_url, wait_until="networkidle")
                page.wait_for_selector("#findingsList .finding")
                self.assertTrue(page.locator("#engBtnRust").is_disabled())
                self.assertIn("Active: Python stdlib (13 rules)", page.locator("#rustEnginePill").inner_text())

                page.click("#tabBtnGithub")
                page.wait_for_selector("#panel-github:not(.hidden)")
                self.assertEqual(page.locator("#ghEngine").input_value(), "python")
                self.assertTrue(page.locator('#ghEngine option[value="rust-syn"]').is_disabled())
                self.assertIn("Active: Python stdlib (13 rules)", page.locator("#rustEnginePill").inner_text())
                self.assertEqual(errors, [])

    def test_b4_b5_vsix_download_bundle_contains_fixed_code_actions_and_clidir_docs(self) -> None:
        conn = HTTPConnection("127.0.0.1", self.studio_httpd.server_port, timeout=5)
        try:
            conn.request("GET", "/downloads/solguard-vscode-2.0.0.vsix")
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()

        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            code_actions_js = zf.read("extension/out/codeActions.js").decode("utf-8")
            ext_readme = zf.read("extension/README.md").decode("utf-8")
            bundled_patcher = zf.read("extension/patch_suggester.py").decode("utf-8")
            bundled_auditor = zf.read("extension/auditor.py").decode("utf-8")

        self.assertIn("endLine", code_actions_js)
        self.assertIn("d.range.start.line === findingLine0", code_actions_js)
        self.assertNotIn("findingLine0 + 1", code_actions_js)
        self.assertIn("solguard.cliDir", ext_readme)
        self.assertIn("Python 3.11+", ext_readme)
        self.assertNotIn("Real-Time", ext_readme)
        self.assertIn("anchor_lang::prelude::ProgramError::ArithmeticOverflow", bundled_patcher)
        self.assertNotIn("ErrorCode::MathOverflow", bundled_patcher)
        self.assertIn("anchor_lang::prelude::ProgramError::ArithmeticOverflow", bundled_auditor)
        self.assertNotIn("ErrorCode::InsufficientBalance", bundled_auditor)

        # Bundled SAMPLE_VULNERABLE_VAULT declare_id! must decode to a valid 32-byte Solana Base58 pubkey
        m_id = re.search(r'declare_id!\("([^"]+)"\)', bundled_auditor)
        self.assertIsNotNone(m_id, "Missing declare_id! in bundled auditor.py")
        b58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        prog_id = m_id.group(1)
        self.assertTrue(all(ch in b58_alphabet for ch in prog_id), f"Non-Base58 declare_id!: {prog_id}")
        acc = 0
        for ch in prog_id:
            acc = acc * 58 + b58_alphabet.index(ch)
        raw_id = acc.to_bytes((acc.bit_length() + 7) // 8, "big") if acc else b""
        raw_id = b"\x00" * (len(prog_id) - len(prog_id.lstrip("1"))) + raw_id
        self.assertEqual(len(raw_id), 32, f"declare_id! must decode to 32 bytes: {prog_id} ({len(raw_id)})")

    def test_b3_sol003_diff_uses_program_error_and_fits_viewports(self) -> None:
        expected_err = "anchor_lang::prelude::ProgramError::ArithmeticOverflow"
        for width, height in ((1440, 900), (390, 844)):
            with self.subTest(size=f"{width}x{height}"):
                page, errors = self._new_page(width, height)
                page.goto(self.studio_url, wait_until="networkidle")
                page.wait_for_selector("#findingsList .finding")

                # Loaded Vulnerable Vault must carry a valid Base58 declare_id!
                editor_src = page.locator("#code").input_value()
                self.assertIn('declare_id!("SoLGuardVu1nVau1t11111111111111111111111111")', editor_src)

                def assert_sol003_diff_for_current_engine(engine_label: str) -> None:
                    card = page.locator(
                        '#findingsList .finding[data-rule="SOL-003"]',
                        has_text="vulnerable_vault.rs:14",
                    ).first
                    self.assertEqual(card.count(), 1, f"Missing SOL-003 line-14 card ({engine_label})")
                    fix_box_text = card.locator(".fix-box").inner_text()
                    self.assertIn(".checked_sub(", fix_box_text, f"Line 14 must suggest checked_sub ({engine_label})")
                    self.assertIn(expected_err, fix_box_text, f"SOL-003 fix hint mismatch ({engine_label})")
                    self.assertNotIn("ErrorCode::InsufficientBalance", fix_box_text)
                    self.assertNotIn("ErrorCode::MathOverflow", fix_box_text)

                    # Lines 15 (+ amount) and 31 (+=) must suggest checked_add, never checked_sub
                    for add_line in (15, 31):
                        add_card = page.locator(
                            '#findingsList .finding[data-rule="SOL-003"]',
                            has_text=f"vulnerable_vault.rs:{add_line}",
                        ).first
                        self.assertEqual(add_card.count(), 1, f"Missing SOL-003 line-{add_line} ({engine_label})")
                        add_fix = add_card.locator(".fix-box").inner_text()
                        self.assertIn(".checked_add(", add_fix, f"Line {add_line} must suggest checked_add ({engine_label})")
                        self.assertNotIn("checked_sub", add_fix, f"Line {add_line} must not suggest checked_sub ({engine_label})")

                    # SOL-002 fix text must match the has_one = authority patch preview (no stray seeds/bump)
                    sol002_card = page.locator('#findingsList .finding[data-rule="SOL-002"]').first
                    self.assertEqual(sol002_card.count(), 1, f"Missing SOL-002 card ({engine_label})")
                    sol002_fix = sol002_card.locator(".fix-box").inner_text()
                    self.assertIn("has_one = authority", sol002_fix)
                    self.assertNotIn("seeds", sol002_fix)

                    # Host #B3: CloseVault.vault (line 48) SOL-002 diff must declare pub authority: Signer<'info>, + has_one
                    close_sol002 = page.locator(
                        '#findingsList .finding[data-rule="SOL-002"]',
                        has_text="vulnerable_vault.rs:48",
                    ).first
                    self.assertEqual(close_sol002.count(), 1, f"Missing CloseVault SOL-002 card ({engine_label})")
                    close_sol002.get_by_role("button", name="Rust Fix Diff").click()
                    close_diff = close_sol002.locator(".diff-panel")
                    self.assertTrue(close_diff.is_visible(), f"CloseVault SOL-002 diff hidden ({engine_label})")
                    close_diff_text = close_diff.inner_text()
                    self.assertIn("pub authority: Signer<'info>,", close_diff_text)
                    self.assertIn("#[account(mut, has_one = authority)]", close_diff_text)
                    close_sol002.get_by_role("button", name="Rust Fix Diff").click()

                    card.get_by_role("button", name="Rust Fix Diff").click()
                    diff_panel = card.locator(".diff-panel")
                    self.assertTrue(diff_panel.is_visible(), f"SOL-003 diff panel hidden ({engine_label})")
                    diff_text = diff_panel.inner_text()
                    self.assertIn(".checked_sub(amount).ok_or(", diff_text)
                    self.assertIn(expected_err, diff_text)
                    self.assertNotIn("ErrorCode::MathOverflow", diff_text)

                    diff_panel.get_by_role("button", name="Copy Unified Diff").click()
                    copied = page.evaluate("navigator.clipboard.readText()")
                    self.assertIn(expected_err, copied)
                    self.assertNotIn("ErrorCode::MathOverflow", copied)

                    overflow = page.evaluate(
                        "document.documentElement.scrollWidth - document.documentElement.clientWidth"
                    )
                    self.assertLessEqual(
                        overflow,
                        0,
                        f"Horizontal overflow after expanding SOL-003 diff ({engine_label}, {width}x{height}): {overflow}",
                    )

                assert_sol003_diff_for_current_engine("python-stdlib")

                if page.locator("#engBtnRust").is_enabled():
                    page.click("#engBtnRust")
                    page.wait_for_function(
                        "() => document.getElementById('auditMeta').innerText.includes('solguard-ast-rust-syn')"
                    )
                    assert_sol003_diff_for_current_engine("rust-syn")

                self.assertEqual(errors, [])

    def test_b3_sol002_manual_review_never_emits_broken_diff(self) -> None:
        import urllib.request
        from auditor import SAMPLE_VULNERABLE_VAULT

        no_auth_key = SAMPLE_VULNERABLE_VAULT.replace("pub authority: Pubkey,", "pub manager: Pubkey,")
        self_named_auth = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateAuth<'info> {
    #[account(mut)]
    pub authority: Account<'info, AuthState>,
}
#[account]
pub struct AuthState {
    pub authority: Pubkey,
}
"""
        for label, src, target_title in (
            ("no_authority_key", no_auth_key, "CloseVault.vault"),
            ("self_named_authority", self_named_auth, "UpdateAuth.authority"),
        ):
            for engine in ("python", "rust-syn"):
                with self.subTest(case=label, engine=engine):
                    req = urllib.request.Request(
                        f"{self.studio_url}/api/audit",
                        data=json.dumps({"source": src, "filename": "vault.rs", "engine": engine}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        body = json.loads(resp.read().decode("utf-8"))
                    sol002 = next(
                        f for f in body["findings"] if f["rule_id"] == "SOL-002" and target_title in f["title"]
                    )
                    self.assertEqual(sol002["patch"]["confidence"], "low")
                    self.assertEqual(sol002["patch"]["patched_lines"], [])
                    self.assertEqual(sol002["patch"]["unified_diff"], "")
                    self.assertEqual(sol002.get("fix_preview", ""), "")

    def test_b6_rules_drawer_13_rules_zero_overlap_and_saved_proof(self) -> None:
        actions_path = ROOT / "evidence" / "browser-actions.json"
        actions_report = json.loads(actions_path.read_text(encoding="utf-8"))
        by_file = {row["file"]: row for row in actions_report["actions"]}

        for width, height in ((1440, 900), (390, 844)):
            with self.subTest(size=f"{width}x{height}"):
                page, errors = self._new_page(width, height)
                page.goto(self.studio_url, wait_until="networkidle")
                page.wait_for_selector("#findingsList .finding")

                page.click("#rulesCatalogBadge")
                page.wait_for_selector("#rulesDrawer:not(.hidden)")
                self.assertNotIn("`", page.locator("#rulesCatalogGrid").inner_text())

                rule_ids = [
                    txt.split()[0]
                    for txt in page.locator("#rulesCatalogGrid .rule-id").all_text_contents()
                ]
                self.assertCountEqual(rule_ids, [f"SOL-{i:03d}" for i in range(1, 14)])

                geometry = page.evaluate(
                    """() => {
                        const cards = [...document.querySelectorAll('#rulesCatalogGrid .rule-item')].map(el => {
                            const r = el.getBoundingClientRect();
                            const idRect = el.querySelector('.rule-id').getBoundingClientRect();
                            const badgeRect = el.querySelector('.rule-item-head .badge').getBoundingClientRect();
                            return {
                                id: (el.querySelector('.rule-id')?.textContent || '').trim().split(/\\s+/)[0],
                                left: r.left,
                                top: r.top,
                                right: r.right,
                                bottom: r.bottom,
                                badgeTopDelta: Math.abs(badgeRect.top - idRect.top),
                                badgeLeftOfIdRight: badgeRect.left < idRect.right - 1,
                            };
                        });
                        const overlaps = [];
                        for (let i = 0; i < cards.length; i++) {
                            for (let j = i + 1; j < cards.length; j++) {
                                const a = cards[i], b = cards[j];
                                if (a.left < b.right - 1 && a.right > b.left + 1 && a.top < b.bottom - 1 && a.bottom > b.top + 1) {
                                    overlaps.push([a.id, b.id]);
                                }
                            }
                        }
                        const clipped = [...document.querySelectorAll('#rulesDrawer, #rulesDrawer *')]
                            .filter(el => el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1)
                            .map(el => el.id || el.className || el.tagName);
                        return { cards, overlaps, clipped };
                    }"""
                )
                self.assertEqual(geometry["overlaps"], [], geometry)
                self.assertEqual(geometry["clipped"], [], geometry)
                for card in geometry["cards"]:
                    self.assertLessEqual(card["badgeTopDelta"], 4, card)
                    self.assertFalse(card["badgeLeftOfIdRight"], card)
                    self.assertGreaterEqual(card["left"], -0.5, card)
                    self.assertLessEqual(card["right"], width + 1, card)

                overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
                self.assertLessEqual(overflow, 0)

                page.get_by_role("button", name="Close Catalog").click()
                self.assertFalse(page.locator("#rulesDrawer").is_visible())

                # Verify committed proof PNG matches browser-actions manifest
                rel_key = f"../screenshots/studio-rules-{width}x{height}.png"
                self.assertIn(rel_key, by_file)
                png_path = ROOT / "screenshots" / f"studio-rules-{width}x{height}.png"
                png_bytes = png_path.read_bytes()
                self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertEqual(hashlib.sha256(png_bytes).hexdigest(), by_file[rel_key]["sha256"])
                self.assertEqual(by_file[rel_key]["errors"], [])
                self.assertEqual(by_file[rel_key]["overflow_px"], 0)
                self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
