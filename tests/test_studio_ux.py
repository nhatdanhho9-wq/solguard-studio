"""Studio layout and sharing regressions. Recorded RPC shapes keep export tests deterministic."""
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import unittest

from playwright.sync_api import expect
import test_ui_playwright as ui

if __package__:
    from .test_ui import _mock_bonk_payload, _mock_jup_payload, _mock_pyusd_payload
else:
    from test_ui import _mock_bonk_payload, _mock_jup_payload, _mock_pyusd_payload


VIEWPORTS = [(1440, 900), (390, 844)]
ROOT = Path(__file__).resolve().parents[1]


class StudioUX(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        harness = ui.TestSolGuardPlaywrightUI
        harness.setUpClass()
        cls.addClassCleanup(harness.tearDownClass)
        cls.studio = harness()

    def open_page(self, size):
        context, page, console, errors = self.studio._new_tracked_page(*size)
        self.addCleanup(context.close)
        self.addCleanup(lambda: self.assertEqual(console + errors, []))
        page.set_default_timeout(7000)
        page.goto(self.studio.base_url, wait_until="networkidle")
        return page

    def assert_fits(self, page, selector):
        self.assertEqual(page.evaluate("document.documentElement.scrollWidth - innerWidth"), 0)
        nodes = page.locator(selector)
        self.assertGreater(nodes.count(), 0)
        self.assertEqual(nodes.evaluate_all("""els => els.filter(el =>
            el.scrollWidth > el.clientWidth + 1 || el.getBoundingClientRect().right > innerWidth + 1
        ).map(el => el.id || el.className)"""), [])

    def test_gutter_wrap_scroll_edits_and_file_switch(self):
        for size in VIEWPORTS:
            with self.subTest(size=size):
                page = self.open_page(size)
                editor = page.locator("#code")
                gutter = page.locator("#lineNumbers")
                expect(gutter).to_have_attribute("aria-hidden", "true")
                if size[0] == 390:
                    self.assertEqual(page.locator("#rulesCatalogBadge").bounding_box()["height"],
                                     page.locator("#rustEnginePill").bounding_box()["height"])
                for button in ("#btnLoadMultiFile", "#fileTabsBar button:last-child", "#btnLoadVuln"):
                    page.click(button)
                    self.assertEqual(gutter.locator("div").count(), editor.input_value().count("\n") + 1)
                # Clicking a finding location scrolls the editor directly to the cited line.
                page.locator("#findingsList .loc-jump").first.click()
                page.wait_for_function("""() => {
                    const e = document.querySelector('#code'), g = document.querySelector('#lineNumbers');
                    return e.scrollTop > 0 && g.scrollTop === e.scrollTop;
                }""")
                editor.fill(("one\n\n" + "wrap " * 35 + "\n") * 22)
                editor.press("Control+End")
                editor.press("Enter")
                expect(gutter.locator("div").last).to_have_attribute("data-number", "68")
                page.wait_for_function("""() => {
                    const e = document.querySelector('#code'), g = document.querySelector('#lineNumbers');
                    return e.scrollTop > 0 && g.scrollTop === e.scrollTop && e.scrollHeight === g.scrollHeight;
                }""")
                self.assertNotEqual(gutter.evaluate("g => getComputedStyle(g).clipPath"), "none")
                editor.press("Control+Home")
                # Chrome may leave a few pixels of padding scrolled past the caret.
                page.wait_for_function("""() => {
                    const e = document.querySelector('#code'), g = document.querySelector('#lineNumbers');
                    return e.selectionStart === 0 && e.scrollTop < parseFloat(getComputedStyle(e).lineHeight)
                        && g.scrollTop === e.scrollTop;
                }""")
                editor.hover()
                page.mouse.wheel(0, -500)
                page.wait_for_function("""() => document.querySelector('#code').scrollTop === 0
                    && document.querySelector('#lineNumbers').scrollTop === 0""")
                self.assert_fits(page, "#code, #lineNumbers")

    def test_comparison_and_offline_controls(self):
        for size in VIEWPORTS:
            with self.subTest(size=size):
                page = self.open_page(size)
                page.route("**/api/health", lambda r: r.fulfill(json={"gpu_triage": {"ready": False}}))
                page.reload(wait_until="networkidle")
                findings = page.locator("#findingsList")
                self.assertGreater(findings.locator(".finding").count(), 1)
                expect(findings.locator(".gpu-help:visible")).to_have_count(1)
                expect(findings.locator('[id^="gpubtn_"]:visible')).to_have_count(1)
                findings.get_by_role("button", name="Why offline?").click()
                expect(page.locator("#offline_aud_0")).to_be_visible()
                expect(findings.locator(".gpu-help")).to_have_attribute("aria-expanded", "true")
                expect(findings.locator('[id^="gpubtn_"]:visible')).to_be_disabled()
                expect(findings.locator(".gpu-disclosure:visible")).to_have_count(0)
                panes = findings.locator(".diff-sbs:visible").first
                expect(panes).to_be_visible()
                for pre in panes.locator("pre").all():
                    self.assertFalse(pre.inner_text().startswith(" "))
                    self.assertLess(pre.locator("span").first.evaluate(
                        "s => parseFloat(getComputedStyle(s).textIndent)"), 0)
                self.assert_fits(page, ".diff-col pre:visible, .diff-pre:visible")

                # Telemetry changes must apply to the current report without a rescan.
                # Only the explicit Explain action may transmit a finding for inference.
                titles = findings.locator(".finding-title").all_text_contents()
                self.assertEqual(len(titles), 12)
                requests = []

                def record_triage(route):
                    requests.append(route.request.post_data_json)
                    route.fulfill(json={"ok": False, "error": "offline"})

                page.route("**/api/gpu-triage", record_triage)
                page.route("**/api/gpu-health", lambda r: r.fulfill(json={"ready": True, "status": "ready"}))
                page.click("#tabBtnTests")
                expect(page.locator("#gpuStatusPill")).to_contain_text("Triage Ready")
                expect(page.locator("#gpuTelemetryBox")).not_to_contain_text("private local inference")
                for term in ("full source file", "selected finding", "Studio server", "/api/gpu-triage"):
                    expect(page.locator("#gpuPrivacy")).to_contain_text(term)
                page.click("#tabBtnAudit")
                expect(page.locator("#offline_aud_0")).to_be_hidden()
                expect(findings.locator(".gpu-help")).to_be_hidden()
                controls = findings.locator('[id^="gpubtn_"]:visible:enabled')
                expect(controls).to_have_count(len(titles))
                notices = findings.locator(".gpu-disclosure:visible")
                expect(notices).to_have_count(len(titles))
                for button, notice in zip(controls.all(), notices.all()):
                    self.assertEqual(button.get_attribute("aria-describedby"), notice.get_attribute("id"))
                    for term in ("full source file", "finding", "Studio server"):
                        self.assertIn(term, notice.inner_text())
                self.assert_fits(page, ".gpu-disclosure:visible")
                audited = page.locator("#code").input_value()
                page.locator("#code").press("Control+End")
                page.keyboard.type("// unpublished edits")
                self.assertNotEqual(page.locator("#code").input_value(), audited)
                self.assertEqual(requests, [])
                controls.nth(1).click()
                expect(page.locator("#gpu_aud_1")).to_contain_text("Static Result Intact")
                self.assertEqual(len(requests), 1)
                self.assertIn(requests[0]["finding"]["rule_id"], titles[1])
                self.assertEqual(requests[0]["source"], audited)
                self.assertEqual(findings.locator(".finding-title").all_text_contents(), titles)
                self.assert_fits(page, "#gpu_aud_1, #gpuStatusPill")

    def test_explain_uses_only_the_matching_audited_file_after_switch(self):
        page = self.open_page(VIEWPORTS[0])
        requests = []
        page.route("**/api/gpu-health", lambda r: r.fulfill(json={"ready": True}))

        def record(route):
            requests.append(route.request.post_data_json)
            route.fulfill(json={"ok": False, "error": "offline"})

        page.route("**/api/gpu-triage", record)
        page.click("#tabBtnTests")
        expect(page.locator("#gpuStatusPill")).to_contain_text("Triage Ready")
        page.click("#tabBtnAudit")
        with page.expect_response("**/api/audit-project") as audit:
            page.click("#btnLoadMultiFile")
        files = audit.value.request.post_data_json["files"]
        first = audit.value.json()["findings"][0]
        expect(page.locator("#findingsList .finding-meta").first).to_contain_text(first["file"])
        other = next(i for i, f in enumerate(files) if f["filename"] != first["file"])
        page.locator("#fileTabsBar button").nth(other).click()
        expect(page.locator("#code")).to_have_value(files[other]["source"])
        self.assertEqual(requests, [])
        page.click("#gpubtn_aud_0")
        expect(page.locator("#gpu_aud_0")).to_contain_text("Static Result Intact")
        expected = next(f["source"] for f in files if f["filename"] == first["file"])
        self.assertEqual(requests, [{"finding": first, "source": expected}])

    def test_benchmark_counts_and_python_first(self):
        report = json.loads((ROOT / "benchmark/external/external_comparison.json").read_text())
        for size in VIEWPORTS:
            with self.subTest(size=size):
                page = self.open_page(size)
                page.click("#tabBtnBenchmark")
                table = page.locator("#benchToolsTableWrap")
                expect(table.locator("tbody tr")).to_have_count(len(report["tools"]))
                for tool in report["tools"]:
                    name = {"solguard": "SolGuard Python CLI", "solguard-rust-ast": "SolGuard Rust engine"}.get(
                        tool["id"], tool["name"])
                    row = table.locator("tbody tr").filter(has_text=name)
                    corpus = tool["real_corpus"]
                    value = str(corpus["total_findings"]) if corpus["ok"] else "N/A"
                    if tool["id"] == "anchor-sentinel":
                        value += "*"
                    cell = row.locator('[data-label="111-File Corpus Noise"]')
                    expect(cell).to_be_visible()
                    expect(cell).to_have_text(value)
                self.assert_fits(page, "#benchToolsTableWrap")
                page.click("#tabBtnTests")
                vsix = page.locator("#panel-tests .card").first
                expect(vsix).to_contain_text("Auto mode detects")
                expect(vsix).to_contain_text("~/.local/bin")
                expect(vsix).to_contain_text("Extensions → … → Install from VSIX")
                expect(vsix).to_contain_text("~/Downloads/solguard-vscode-2.0.0.vsix")
                expect(vsix).to_contain_text("vscode-extension/solguard-vscode-2.0.0.vsix")
                expect(vsix).to_contain_text("solguard.rustBin")
                first = page.locator("#pythonTrial")
                expect(first).to_have_text("python3 solguard_cli.py rules")
                self.assertLess(first.bounding_box()["y"], page.locator("#cliTrial").bounding_box()["y"])
                self.assert_fits(page, "#pythonTrial, #cliTrial, #vsixInstallCmd, #vsixCheckoutCmd")

    def test_interactive_disclosure_cues_and_tab5_copy_fallback(self):
        for size in VIEWPORTS:
            with self.subTest(size=size):
                page = self.open_page(size)
                badge = page.locator("#rulesCatalogBadge")
                expect(badge).to_have_attribute("aria-controls", "rulesDrawer")
                expect(badge).to_have_attribute("aria-expanded", "false")
                badge.click()
                expect(badge).to_have_attribute("aria-expanded", "true")
                expect(page.locator("#rulesDrawer")).to_be_visible()
                page.get_by_role("button", name="Close Catalog").click()
                expect(badge).to_have_attribute("aria-expanded", "false")

                first_card = page.locator("#findingsList .finding").nth(0)
                second_card = page.locator("#findingsList .finding").nth(1)
                ap0 = first_card.get_by_role("button", name="Attack Path")
                df0 = first_card.get_by_role("button", name="Rust Fix Diff")
                expect(ap0).to_have_attribute("aria-expanded", "true")
                expect(df0).to_have_attribute("aria-expanded", "true")
                ap0.click()
                expect(ap0).to_have_attribute("aria-expanded", "false")
                expect(page.locator("#ap_aud_0")).to_be_hidden()
                ap0.click()
                expect(ap0).to_have_attribute("aria-expanded", "true")
                expect(page.locator("#ap_aud_0")).to_be_visible()

                ap1 = second_card.get_by_role("button", name="Attack Path")
                expect(ap1).to_have_attribute("aria-expanded", "false")
                ap1.click()
                expect(ap1).to_have_attribute("aria-expanded", "true")
                expect(page.locator("#ap_aud_1")).to_be_visible()

                # Adversarial edge case: clipboard denied on Tab 5 details copy buttons selects full command.
                page.click("#tabBtnTests")
                for summary in page.locator("#panel-tests details summary").all():
                    summary.click()
                page.context.clear_permissions()
                page.context.grant_permissions([])
                details_btns = page.locator("#panel-tests details .copy-command")
                expect(details_btns).to_have_count(3)
                for idx in range(3):
                    btn = details_btns.nth(idx)
                    expected = btn.evaluate("b => b.previousElementSibling.textContent")
                    btn.click()
                    expect(btn).to_contain_text("manually")
                    self.assertEqual(page.evaluate("getSelection().toString()"), expected)
                self.assert_fits(page, "#panel-tests details code, #panel-tests details .copy-command")

    def test_filtered_exports_link_replay_and_clear(self):
        mint, program, bonk = _mock_pyusd_payload(), _mock_jup_payload(), _mock_bonk_payload()
        mint["checks"].append({"status": "INFO", "title": "Freeze authority", "detail": "Set"})
        payloads = {data["address"]: data for data in (mint, program, bonk)}
        for size in VIEWPORTS:
            with self.subTest(size=size):
                page = self.open_page(size)
                page.route("**/api/inspect-rpc", lambda r: r.fulfill(json=payloads[r.request.post_data_json["address"]]))
                page.click("#tabBtnRpc")
                page.click('#presetBtns button[data-address="' + mint["address"] + '"]')
                facts = page.locator("#rpcFacts")
                expect(facts).to_contain_text("Mint extensions (8)")
                self.assertEqual(facts.locator("code").all_inner_texts(), mint["extensions"])
                page.locator("#rpcFilter").press_sequentially("Freeze authority")
                page.click("#rpcCopy")
                expect(page.locator("#rpcFeedback")).to_have_text("Markdown copied")
                markdown = page.evaluate("navigator.clipboard.readText()")
                self.assertIn("## SolGuard Studio · Token-2022 Mint", markdown)
                self.assertNotIn("Token\\-2022", markdown)
                self.assertIn("\n### Visible checks (1)\n", markdown)
                self.assertIn("Freeze authority", markdown)
                self.assertNotIn("Mint authority active", markdown)
                for button, contents in (("#rpcMarkdown", markdown), ("#rpcDownload", mint)):
                    with page.expect_download() as download:
                        page.click(button)
                    text = download.value.path().read_text()
                    self.assertEqual(json.loads(text) if button == "#rpcDownload" else text, contents)
                page.click("#rpcLink")
                expect(page.locator("#rpcFeedback")).to_have_text("Link copied")
                url = page.evaluate("navigator.clipboard.readText()")
                self.assertEqual(parse_qs(urlsplit(url).query), {
                    "tab": ["rpc"], "address": [mint["address"]], "filter": ["Freeze authority"]})
                page.goto(url, wait_until="networkidle")
                expect(page.locator("#rpcFilter")).to_have_value("Freeze authority")
                expect(page.locator("#rpcCount")).to_have_text("1 of 2 checks")
                self.assert_fits(page, "#rpcFacts, #rpcExports, #rpcActions")
                # Browsers can deny clipboard access on non-HTTPS preview hosts.
                page.context.clear_permissions()
                page.context.grant_permissions([])
                manual = page.locator("#rpcManual")
                for button, value in (("#rpcCopy", markdown), ("#rpcLink", url)):
                    page.click(button)
                    expect(manual).to_be_visible()
                    expect(manual).to_have_value(value)
                    self.assertEqual(manual.evaluate("e => e.value.slice(e.selectionStart, e.selectionEnd)"), value)
                page.click('#presetBtns button[data-address="' + program["address"] + '"]')
                expect(facts).to_contain_text(program["program_data"])
                expect(manual).to_be_hidden()
                expect(manual).to_have_value("")
                expect(facts).to_contain_text(str(program["program_data_slot"]))
                expect(facts).not_to_contain_text("Mint extensions")
                expect(page.locator("#rpcFilter")).to_have_value("")
                page.fill("#rpcAddr", "changed")
                expect(facts).to_be_empty()
                expect(page.locator("#rpcExports")).to_be_hidden()
