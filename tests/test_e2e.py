"""Browser regressions and opt-in mainnet evidence. Run from the repository root.

python3 -m unittest discover -s tests -p test_e2e.py -v
Recheck the public Studio after deployment with:
SOLGUARD_CHECK_DEPLOYED=1 python3 -m unittest tests.test_e2e.BrowserJourneys.test_deployed_file_selection_and_wrapped_diffs
Set SOLGUARD_BROWSER_PROOF to an empty staging directory to capture live journeys.
Copy its evidence/ and screenshots/ into the checkout only after all tests pass.
The archive-only retry check never stands in for a live RPC request.
"""
from contextlib import nullcontext
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from playwright.sync_api import expect

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT
from server import SAMPLE_TOKEN2022_MULTIFILE
import test_ui_playwright as ui

ROOT = Path(__file__).resolve().parents[1]
VSIX = "solguard-vscode-2.0.0.vsix"
VIEWPORTS = ((1440, 900), (390, 844))
OUTPUT = os.getenv("SOLGUARD_BROWSER_PROOF")
CAPTURES = (*VIEWPORTS, (1920, 1080)) if OUTPUT else VIEWPORTS
SOURCES = ("inspector.html", "index.html", "demo_submission/inspector-jupiter-retry.json")


def source_hashes():
    return {f: sha256((ROOT / f).read_bytes()).hexdigest() for f in SOURCES}


def snapshot(name):
    return json.loads((ROOT / f"demo_submission/inspector-{name}.json").read_text())


class Gallery(unittest.TestCase):
    def test_sol002_viewport_proof(self):
        folder = (Path(OUTPUT) if OUTPUT else ROOT) / "evidence"
        for width, height in VIEWPORTS:
            path = folder / f"sol002-signer-align-{width}x{height}.png"
            with self.subTest(file=path.name), path.open("rb") as png:
                header = png.read(24)
                self.assertEqual(header[:16], b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
                self.assertEqual(struct.unpack(">II", header[16:]), (width, height),
                                 "Capture the whole viewport, not a cropped patch panel.")

    def test_saved_actions_match_current_ui(self):
        base = Path(OUTPUT) if OUTPUT else ROOT
        folder = base / "evidence"
        report = json.loads((folder / "browser-actions.json").read_text())
        self.assertEqual(report["source_sha256"], source_hashes(),
                         "UI changed. Regenerate the browser evidence as described in evidence/README.md.")
        files = {row["file"] for row in report["actions"]}
        package_hash = sha256((ROOT / "vscode-extension" / VSIX).read_bytes()).hexdigest()
        for w, h in VIEWPORTS:
            for name in ("benchmark", "all-cases", "sealevel", "dx", "sol002-signer-align",
                         "rpc", "rpc-pyusd", "rpc-jupiter", "rpc-manual-copy",
                         "inspector-filter", "invalid-address", "../screenshots/inspector-retry",
                         "../screenshots/inspector-program", "../screenshots/inspector-fields",
                         "../screenshots/studio-github", "../screenshots/studio-github-error",
                         "../screenshots/studio-github-clone-error",
                         "../screenshots/studio-github-findings", "../screenshots/studio-attack-path-gpu",
                         "../screenshots/studio-rules", "../screenshots/studio-preset-multifile"):
                self.assertIn(f"{name}-{w}x{h}.png", files)
        for row in report["actions"]:
            path = folder / row["file"]
            if path.name.startswith("dx-"):
                self.assertEqual(row["info"], f"{VSIX} sha256 {package_hash}",
                                 "Refresh the DX download evidence after rebuilding the VSIX.")
            if path.name.startswith("studio-github-clone-error-"):
                self.assertEqual(row["source"], "live-http-400")
                self.assertIn("Repository not found or private", row["info"])
                self.assertNotRegex(row["info"], "(?i)authentication failed|fatal:|username")
            self.assertEqual(row["errors"], [], path)
            self.assertEqual(row["overflow_px"], 0, path)
            for name in (row["file"], *row["aliases"]):
                self.assertEqual(sha256((folder / name).read_bytes()).hexdigest(), row["sha256"], name)


class ReviewWorkflow(unittest.TestCase):
    def test_staged_commit_and_pull_request_review(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)

            def run(*args, rc=0):
                result = subprocess.run(args, cwd=repo, text=True, capture_output=True,
                                        env=dict(os.environ, SOLGUARD_FAIL_ON="high",
                                                 SOLGUARD_ENGINE="rust-syn", GIT_CONFIG_GLOBAL=os.devnull))
                self.assertEqual(result.returncode, rc, result.stdout + result.stderr)
                return result.stdout + result.stderr

            run("git", "init", "-q")
            run("git", "config", "user.name", "Test")
            run("git", "config", "user.email", "test@example.org")
            run("bash", ROOT / "scripts/install-pre-commit.sh", temp)
            source = repo / "vault.rs"
            source.write_text(SAMPLE_VULNERABLE_VAULT)
            run("git", "add", source.name)
            self.assertIn("Commit blocked", run("git", "commit", "-m", "unsafe", rc=1))
            (repo / "changes.patch").write_text(run("git", "diff", "--cached", "-U0"))
            run(sys.executable, ROOT / "solguard_cli.py", "scan", source.name,
                "--engine", "rust-syn", "--format", "json", "--fix-preview", "-o", "audit.json")
            report = json.loads((repo / "audit.json").read_text())
            self.assertIn("SOL-003", {f["rule_id"] for f in report["findings"]})
            run(sys.executable, ROOT / "pr_comment_bot.py", "--dry-run", "--report-json", "audit.json",
                "--diff-file", "changes.patch", "--fail-on", "high", "-o", "review.json", rc=1)
            review = json.loads((repo / "review.json").read_text())
            self.assertEqual(review["event"], "REQUEST_CHANGES")
            self.assertTrue(any(c["path"] == source.name and "checked_sub" in c["body"]
                                and "```suggestion" in c["body"] for c in review["comments"]))
            source.write_text(SAMPLE_SECURE_VAULT)
            run("git", "add", source.name)
            self.assertIn("[SolGuard:rust-syn] PASS", run("git", "commit", "-m", "hardened"))


class BrowserJourneys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        harness = ui.TestSolGuardPlaywrightUI
        harness.setUpClass()
        cls.addClassCleanup(harness.tearDownClass)
        cls.harness = harness()
        cls.actions = []
        cls.sources = source_hashes()
        if OUTPUT:
            for name in ("evidence", "screenshots"):
                (Path(OUTPUT) / name).mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        if not OUTPUT or not getattr(cls, "actions", None):
            return
        if cls.sources != source_hashes():
            raise AssertionError("Sources changed during capture")
        report = dict(utc=datetime.now(timezone.utc).isoformat(), browser=cls.harness.browser.version,
                      source_sha256=cls.sources, actions=cls.actions)
        (Path(OUTPUT) / "evidence/browser-actions.json").write_text(json.dumps(report, indent=2) + "\n")

    def visit(self, width, height):
        ctx, page, self.console, self.exceptions = self.harness._new_tracked_page(width, height)
        self.addCleanup(ctx.close)
        self.size = f"{width}x{height}"
        self.page = page
        return page

    def check_frame(self, state, *, info="", full=True, source="live", through=None, expected_http=()):
        page = self.page
        # Only the secondary case matrices can scroll independently on mobile.
        self.harness._assert_no_horizontal_overflow(page, state, allow_table_scroll=self.size == "390x844")
        if page.is_visible("#benchToolsTableWrap"):
            self.assertEqual(page.eval_on_selector("#benchToolsTableWrap", "el => el.scrollWidth-el.clientWidth"), 0)
        overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        self.assertEqual(overflow, 0, state)
        self.assertEqual(self.console, list(expected_http), state)
        self.assertEqual(self.exceptions, [], state)
        if OUTPUT and (self.size != "1920x1080" or state in
                       ("benchmark", "rpc", "dx", "inspector-filter", "invalid-address")):
            if full:
                page.evaluate("scrollTo({top:0, left:0, behavior:'instant'})")
            file = f"{state}-{self.size}.png"
            mode = "mobile" if self.size == "390x844" else "desktop"
            if state == "studio":
                file = f"studio-{mode}-{self.size}.png"
            if state == "inspector-address":
                file = f"inspector-address-{page.viewport_size['width']}-full.png"
            if state.startswith(("studio", "inspector")) and state != "inspector-filter":
                file = "../screenshots/" + file
            location = Path(OUTPUT) / "evidence" / file
            clip = None
            if through:
                bottom = page.locator(through).evaluate("el => Math.ceil(el.getBoundingClientRect().bottom)")
                clip = dict(x=0, y=0, width=page.viewport_size["width"], height=bottom + 8)
            png = page.screenshot(path=location, animations="disabled", full_page=full, clip=clip)
            aliases = {"rpc": "studio-rpc", "benchmark": "studio-benchmark", "dx": "studio-dx",
                       "inspector": "inspector-" + mode, "inspector-filter": "inspector-transfer-hook"}
            names = [file]
            if state in aliases and self.size != "1920x1080":
                alias = f"../screenshots/{aliases[state]}-{self.size}.png"
                (Path(OUTPUT) / "evidence" / alias).write_bytes(png)
                names.append(alias)
            self.actions.append(dict(file=file, aliases=names[1:], sha256=sha256(png).hexdigest(),
                                     source=source, info=info, errors=self.console[len(expected_http):] + self.exceptions,
                                     overflow_px=overflow))
            if expected_http:
                self.actions[-1]["expected_http_errors"] = list(expected_http)
        self.assertEqual(self.console, list(expected_http), state)
        self.assertEqual(self.exceptions, [], state)

    def check_text_bounds(self, selector, single_line=False):
        # An overflow:auto link can lose the final glyphs while the page fits perfectly.
        items = self.page.locator(selector)
        self.assertGreater(items.count(), 0, selector)
        failures = items.evaluate_all("""(nodes, single) => nodes.filter(el => {
            const range = document.createRange();
            range.selectNodeContents(el);
            const rects = Array.from(range.getClientRects()).filter(r => r.width);
            if (!rects.length || (single && new Set(rects.map(r=>r.top)).size > 1)) return true;
            for (let box = el; box; box = box.parentElement) {
                if (box !== el && getComputedStyle(box).overflowX === 'visible') continue;
                const bounds = box.getBoundingClientRect();
                if (rects.some(r => r.left < bounds.left-1 || r.right > bounds.right+1)) return true;
            }
            return el.scrollWidth > el.clientWidth + 1;
        }).map(el => el.innerText.slice(0,80))""", single_line)
        self.assertEqual(failures, [], f"{self.size} {selector}")

    def download(self, selector):
        with self.page.expect_download() as dl:
            self.page.click(selector)
        return dl.value.path().read_bytes()

    def test_mobile_file_selection_and_wrapped_diffs(self):
        for width, height in VIEWPORTS:
            with self.subTest(width=width):
                self.check_file_selection_and_diffs(self.harness.base_url, width, height)

    if os.getenv("SOLGUARD_CHECK_DEPLOYED") == "1":
        def test_deployed_file_selection_and_wrapped_diffs(self):
            self.assertFalse(OUTPUT, "Keep deployed checks separate from local screenshot capture.")
            origin = "https://solguard.dtmino.com"
            with self.subTest(route="/"):
                # Compare the static response before browser-specific CDN injection.
                html = subprocess.check_output(
                    ["curl", "--fail", "--silent", "--show-error", "--compressed",
                     "--max-time", "15", origin + "/"], timeout=20)
                self.assertEqual(sha256(html).hexdigest(), self.sources["index.html"],
                                 "Public / differs from this checkout's index.html")
            for width, height in VIEWPORTS:
                with self.subTest(width=width):
                    self.check_file_selection_and_diffs(origin, width, height)

    def check_file_selection_and_diffs(self, base_url, width, height):
        page = self.visit(width, height)
        with page.expect_response("**/api/audit") as audit:
            self.assertEqual(page.goto(base_url).status, 200)
        page.wait_for_selector("#findingsList .diff-pre")
        with self.subTest(preset="vault"):
            patch = audit.value.json()["findings"][0]["patch"]["unified_diff"]
            self.assertIn("has_one = authority", patch)
            self.assertIn("Signer<'info>", patch)
            self.assertIn("UncheckedAccount<'info>", patch)
            self.check_visible_patch(patch, capture_signer=True)

        page.click("#engBtnRust")
        page.wait_for_selector("#sevCounts .b-rust")
        with page.expect_response("**/api/audit-project") as project:
            page.click("#btnLoadMultiFile")
        page.wait_for_selector("#sevCounts .b-file")
        with self.subTest(preset="multifile"):
            self.check_visible_patch(project.value.json()["findings"][0]["patch"]["unified_diff"])
        tabs = page.locator("#fileTabsBar .file-tab")
        self.assertEqual(tabs.all_inner_texts(), [f["filename"] for f in SAMPLE_TOKEN2022_MULTIFILE])
        self.check_text_bounds("#fileTabsBar .file-tab", single_line=True)
        self.assertIn("Scroll", page.inner_text("#sourceHint"))
        for index in (1, 0):
            tabs.nth(index).click()
            selected = SAMPLE_TOKEN2022_MULTIFILE[index]
            self.assertEqual(page.inner_text(".file-tab.active"), selected["filename"])
            self.assertEqual(tabs.nth(index).get_attribute("aria-pressed"), "true")
            self.assertEqual(tabs.nth(1 - index).get_attribute("aria-pressed"), "false")
            self.assertEqual(page.input_value("#code"), selected["source"])
            self.check_text_bounds("#fileTabsBar, #fileTabsBar .file-tab, #sourceHint")
            expect(page.locator("#fileTabsBar")).to_be_in_viewport(ratio=1)
        self.harness._assert_no_horizontal_overflow(page, "multi-file project")
        self.assertEqual(self.console + self.exceptions, [])
        page.context.close()

    def check_visible_patch(self, patch, *, capture_signer=False):
        panel = self.page.locator("#findingsList .diff-panel:visible").first
        self.check_text_bounds("#findingsList .diff-pre:visible, #findingsList .diff-col pre:visible, "
                               "#findingsList .diff-head:visible")
        self.assertEqual(panel.locator(".diff-pre").inner_text(), patch)
        # A panel screenshot can hide clipping by a scrollable ancestor.
        panel.evaluate("el => el.scrollIntoView({block: 'center', behavior: 'instant'})")
        expect(panel).to_be_in_viewport(ratio=1)
        if capture_signer:
            self.check_frame("sol002-signer-align", info="Withdraw.vault: has_one + Signer", full=False)
        panel.get_by_role("button", name="Copy Unified Diff").click()
        panel.get_by_text("Copied!", exact=True).wait_for()
        self.assertEqual(self.page.evaluate("navigator.clipboard.readText()"), patch)

    def test_archived_authority_map_and_retry(self):
        for width, height in VIEWPORTS:
            for host in (self.harness.base_url, self.harness.standalone_base_url):
                with self.subTest(width=width, host=host):
                    page = self.visit(width, height)
                    mint = snapshot("pyusd")
                    retry = snapshot("jupiter-retry")
                    reads = {r["address"]: r for r in [mint, retry]}
                    page.route("**/api/inspect-rpc", lambda r: r.fulfill(
                        json=reads[r.request.post_data_json["address"]]))
                    self.assertEqual(page.goto(host + "/inspector").status, 200)
                    page.wait_for_selector("#report")
                    self.assertCountEqual(page.locator(".node a").all_text_contents(),
                                          [mint["mint_authority"], mint["freeze_authority"]])
                    self.check_text_bounds(".node a, #account, #facts a code")
                    for link in page.locator(".node a").all():
                        key = link.inner_text()
                        page.get_by_role("button", name="Copy address " + key, exact=True).click()
                        page.wait_for_function("async key => await navigator.clipboard.readText() === key", arg=key)
                    self.assertTrue(page.locator('a[href$=".vsix"]').first.is_visible())
                    target = "/downloads/" + VSIX
                    self.assertEqual(self.download('a[href$=".vsix"]'), (ROOT / "vscode-extension" / VSIX).read_bytes())
                    self.assertEqual(page.get_attribute('a[href$=".vsix"]', "href"), target)
                    page.get_by_role("button", name="Jupiter v6").click()
                    page.wait_for_selector('#facts dt:text-is("ProgramData retry")', timeout=5000)
                    self.assertIn(retry["program_data"], page.inner_text("#facts"))
                    self.assertEqual(page.locator(".node a").inner_text(), retry["upgrade_authority"])
                    self.check_text_bounds(".node a, #account, #facts a code")
                    if host == self.harness.standalone_base_url:
                        self.check_frame("inspector-retry", source="demo_submission/inspector-jupiter-retry.json",
                                         info=f"Replay slot {retry['slot']}, ProgramData {retry['program_data_slot']}")
                    self.assertIn("v2.0.1", page.inner_text("header"))
                    page.fill("#rpcAddr", "invalid")
                    self.assertEqual(page.locator('#presets [aria-pressed=true]').count(), 0)
                    page.unroute("**/api/inspect-rpc")
                    page.press("#rpcAddr", "Enter")
                    page.wait_for_selector('#message[data-error=true]')
                    self.assertEqual(page.locator('#presets [aria-pressed=true]').count(), 0)
                    self.assertFalse(page.is_visible("#report"))
                    page.context.close()

    def test_rpc_groups_filter_and_download(self):
        mint = snapshot("pyusd")
        for width, height in VIEWPORTS:
            with self.subTest(width=width):
                page = self.visit(width, height)
                page.route("**/api/inspect-rpc", lambda r: r.fulfill(json=mint))
                page.goto(self.harness.base_url)
                page.wait_for_selector("#findingsList .finding")
                page.click("#tabBtnRpc")
                page.locator("#presetBtns").get_by_text("PYUSD", exact=True).click()
                page.wait_for_selector("#rpcChecks .finding")
                for address in (mint["mint_authority"], mint["freeze_authority"]):
                    self.assertEqual(page.inner_text("#rpcChecks").count(address), 1)
                for check in mint["checks"]:
                    self.assertIn(check["title"], page.inner_text("#rpcChecks"))
                page.locator("#rpcFilter").press_sequentially("Freeze")
                self.assertIn("Freeze authority", page.inner_text("#rpcChecks"))
                self.assertNotIn("Mint authority", page.inner_text("#rpcChecks"))
                self.assertEqual(json.loads(self.download("#rpcDownload")), mint)
                # #B12: Verify and capture #rpcManual clipboard-denied fallback at both viewports.
                page.context.clear_permissions()
                page.context.grant_permissions([])
                page.click("#rpcCopy")
                manual = page.locator("#rpcManual")
                expect(manual).to_be_visible()
                expect(page.locator("#rpcFeedback")).to_have_text("Copy the selected text manually.")
                manual_val = manual.input_value()
                self.assertIn("Freeze authority", manual_val)
                self.assertEqual(manual.evaluate("e => e.value.slice(e.selectionStart, e.selectionEnd)"), manual_val)
                self.check_frame(
                    "rpc-manual-copy",
                    source="demo_submission/inspector-pyusd.json",
                    info="Clipboard denied fallback (#rpcManual visible and selected)",
                    through="#rpcActions",
                )
                page.fill("#rpcAddr", "invalid")
                self.assertFalse(page.is_visible("#rpcDownload"))
                self.assertEqual(page.inner_text("#rpcChecks"), "")
                self.assertEqual(self.console + self.exceptions, [])
                page.context.close()

    def test_offline_feedback(self):
        for width, height in VIEWPORTS:
            with self.subTest(width=width):
                page = self.visit(width, height)
                sent = []
                page.on("request", lambda r: sent.append(r.url) if r.url.endswith("/api/gpu-triage") else None)
                page.goto(self.harness.base_url)
                page.wait_for_selector("#findingsList .finding")
                self.assertTrue(page.is_visible("#sourceHint"))
                self.assertTrue(page.eval_on_selector("#code", """el => {
                    const style = getComputedStyle(el);
                    const lines = (el.clientHeight - parseFloat(style.paddingTop)
                        - parseFloat(style.paddingBottom)) / parseFloat(style.lineHeight);
                    return Number.isInteger(lines) && el.scrollHeight > el.clientHeight;
                }"""))
                if "Offline" in page.inner_text("#gpuStatusPill"):
                    page.locator("#findingsList .gpu-help").first.click()
                    self.assertIn("offline", page.inner_text("#offline_aud_0"))
                    self.assertTrue(page.is_disabled("#gpubtn_aud_0"))
                    self.assertFalse(sent)
                self.assertEqual(self.console + self.exceptions, [])
                page.context.close()

    def test_github_empty_input(self):
        for width, height in VIEWPORTS:
            with self.subTest(width=width):
                page = self.visit(width, height)
                page.goto(self.harness.base_url)
                page.wait_for_selector("#findingsList .finding")
                page.click("#tabBtnGithub")
                for field in ("ghUrl", "ghSubdir", "ghBranch", "ghEngine"):
                    label = page.locator(f'label[for="{field}"]')
                    self.assertTrue(label.is_visible())
                    self.assertTrue(label.inner_text().strip())
                page.fill("#ghUrl", "")
                page.click("#btnAuditGithub")
                page.wait_for_selector("#ghFindingsList .finding", timeout=5000)
                self.assertIn("GitHub", page.inner_text("#ghFindingsList"))
                self.assertTrue(page.is_enabled("#btnAuditGithub"))
                self.check_frame("studio-github-error", info=page.inner_text("#ghFindingsList"))
                # Use real Git and a real HTTP 400. Keep ordinary verification offline.
                url = "https://github.com/nhatdanhho9-wq/solguard-nonexistent-repo-404-check"
                page.fill("#ghUrl", url)
                page.fill("#ghSubdir", "")
                expected_http = []

                def record_http_error(msg):
                    if (msg.type == "error" and msg.location["url"] == self.harness.base_url + "/api/audit-github"
                            and msg.text == "Failed to load resource: the server responded with a status of 400 (Bad Request)"):
                        expected_http.append(msg.text)

                page.on("console", record_http_error)
                with tempfile.TemporaryDirectory() as tmp:
                    missing = (Path(tmp) / "missing.git").as_uri()
                    local = patch.dict(os.environ, GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="1",
                                       GIT_CONFIG_KEY_0=f"url.{missing}.insteadOf", GIT_CONFIG_VALUE_0=url + ".git")
                    git_env = nullcontext() if OUTPUT else local
                    with git_env, page.expect_response("**/api/audit-github", timeout=60000) as response:
                        page.click("#btnAuditGithub")
                        page.wait_for_selector("#ghFindingsList .finding", timeout=60000)
                self.assertEqual(response.value.status, 400)
                clone_err = response.value.json()
                self.assertFalse(clone_err["ok"])
                self.assertIn("Repository not found or private", clone_err["error"])
                self.assertNotRegex(clone_err["error"], "(?i)authentication failed|fatal:|username")
                expect(page.locator("#ghFindingsList")).to_contain_text("GitHub Audit Error")
                expect(page.locator("#ghFindingsList")).to_contain_text(clone_err["error"])
                expect(page.locator("#ghFindingsList")).to_contain_text("Check the public repository URL")
                self.assertTrue(page.is_enabled("#btnAuditGithub"))
                self.assertFalse(page.is_visible("#ghToolbar"))
                self.assertLessEqual(len(expected_http), 1)
                # Chromium logs the deliberate 400 as a console message. Preserve it separately.
                self.check_frame("studio-github-clone-error", source="live-http-400" if OUTPUT else "local-git-400",
                                 info=page.inner_text("#ghFindingsList"), expected_http=expected_http)
                page.context.close()

    def test_catalog(self):
        for width, height in CAPTURES:
            with self.subTest(width=width):
                page = self.visit(width, height)
                page.goto(self.harness.base_url)
                page.wait_for_selector("#findingsList .finding")
                page.click("#rulesCatalogBadge")
                page.wait_for_selector("#rulesDrawer:not(.hidden)")
                ids = page.locator("#rulesCatalogGrid .rule-id").all_text_contents()
                self.assertCountEqual([s.split()[0] for s in ids], [f"SOL-{i:03}" for i in range(1, 14)])
                self.assertTrue(page.locator("#rulesDrawer, #rulesDrawer *").evaluate_all(
                    "els => els.every(el => !el.clientWidth || el.scrollWidth <= el.clientWidth + 1)"))
                self.check_frame("studio-rules", info="SOL-001..013", through="#rulesDrawer")
                page.get_by_role("button", name="Close Catalog").click()
                self.assertFalse(page.is_visible("#rulesDrawer"))
                page.context.close()

    def test_dataset_and_dx(self):
        for width, height in CAPTURES:
            with self.subTest(width=width):
                page = self.visit(width, height)
                self.assertEqual(page.goto(self.harness.base_url).status, 200)
                page.wait_for_selector("#findingsList .finding")
                page.click("#tabBtnBenchmark")
                page.wait_for_selector("#benchToolsTableWrap tbody tr")
                for key, expected, count, tp, fp in [
                    ("in_scope_idiomatic", "100.0%", 81, 42, 0),
                    ("all_idiomatic", "100.0%", 81, 42, 0),
                    ("sealevel_attacks_all", "96.3%", 35, 13, 1),
                    ("all_cases_incl_manual_secure", "98.8%", 92, 42, 1),
                ]:
                    page.select_option("#benchSliceSel", key)
                    kpis = page.inner_text("#benchKpiGrid")
                    self.assertIn(f"{count} cases", kpis)
                    self.assertIn(f"{expected} (TP={tp}, FP={fp})", kpis)
                    table = page.locator("#benchToolsTableWrap")
                    self.assertIn("IDL 0.30", table.inner_text())
                    all_rows = table.locator("tbody tr")
                    self.assertEqual(all_rows.count(), 8)
                    for row in all_rows.all():
                        blocked = "Blocked" in row.inner_text()
                        expected_run = f"{0 if blocked else count}/{count}"
                        star = "*" if "Anchor Sentinel" in row.inner_text() else ""
                        self.assertEqual(row.locator("td").nth(1).inner_text(), expected_run + star)
                        if blocked:
                            self.assertIn("failed", row.locator("td").nth(9).inner_text().lower())
                    rows = all_rows.filter(has_text="SolGuard")
                    self.assertEqual(rows.count(), 2)
                    for row in rows.all():
                        self.assertEqual(row.locator("td").nth(8).inner_text().strip(), expected)
                    if key != "all_idiomatic":
                        label = {"in_scope_idiomatic": "benchmark", "sealevel_attacks_all": "sealevel",
                                 "all_cases_incl_manual_secure": "all-cases"}[key]
                        self.check_frame(label, info=f"{key} F1 {expected}", full=True,
                                         through="#benchToolsTableWrap")
                if width == 1440 and OUTPUT:
                    page.locator("#realWorldTableWrap").scroll_into_view_if_needed()
                    self.check_frame("studio-realworld", full=False)
                page.click("#tabBtnTests")
                page.wait_for_function("""() => {
                    const text = document.getElementById('testOutput').innerText;
                    const gpu = document.getElementById('gpuTelemetryBox').innerText;
                    return text.includes('Ran ') && text.includes('OK')
                        && !gpu.includes('Probing') && !gpu.includes('Querying');
                }""")
                self.assertNotRegex(page.inner_text("#panel-tests"), r"Errno|URLError|Connection refused")
                self.check_text_bounds("#panel-tests .cmd-box, #testOutput")
                trial = page.inner_text("#cliTrial")
                self.assertLess(trial.index("cargo build --release"), trial.index("--engine rust-syn"))
                self.assertNotIn("install-pre-commit", trial)
                self.assertNotIn("pr_comment_bot", trial)
                for title, command in [
                    ("Export SARIF", "--format sarif --output solguard.sarif"),
                    ("Install pre-commit hook", "bash scripts/install-pre-commit.sh"),
                    ("GitHub PR bot", "pr_comment_bot.py --base-ref HEAD~1 --dry-run"),
                ]:
                    details = page.locator("#panel-tests details").filter(has_text=title)
                    details.locator("summary").click()
                    self.assertIn(command, details.locator("code").inner_text())
                self.assertEqual(page.locator("#panel-tests details[open] code:visible").count(), 3)
                self.check_text_bounds("#panel-tests details code")
                archive = self.download("#btnDownloadVsix")
                self.assertEqual(archive, (ROOT / "vscode-extension" / VSIX).read_bytes())
                page.eval_on_selector("#testOutput", "el => el.scrollTop=el.scrollHeight")
                self.check_frame("dx", info=VSIX + " sha256 " + sha256(archive).hexdigest())
                for button in page.locator("#panel-tests .copy-command").all():
                    command = button.evaluate("b => b.previousElementSibling.textContent")
                    button.click()
                    page.wait_for_function("async s => await navigator.clipboard.readText() === s", arg=command)
                page.context.close()

    def live_inspector(self):
        page = self.page
        with page.expect_response("**/api/inspect-rpc") as response:
            page.goto(self.harness.base_url + "/inspector")
        mint = response.value.json()
        self.assertTrue(mint["ok"], mint)
        page.wait_for_selector("#report")
        self.assertIn("PYUSD", page.inner_text("#title"))
        self.assertCountEqual(page.locator(".node a").all_text_contents(),
                              [mint["mint_authority"], mint["freeze_authority"]])
        self.check_text_bounds(".node a, #account, #facts a code")
        slot = f"PYUSD slot {mint['slot']}"
        self.check_frame("inspector", info=slot)
        if page.viewport_size["width"] == 390:
            page.locator("#extensions").scroll_into_view_if_needed()
            self.check_frame("inspector-extensions", info=slot, full=False)
        node = page.locator(".node").filter(has_text=mint["freeze_authority"])
        node.locator("summary").press("Enter")
        fields = [r for r in mint["authorities"] if r["address"] == mint["freeze_authority"]]
        self.assertEqual(node.locator(".sources code:visible").all_text_contents(),
                         [r["group"] + "." + r["field"] for r in fields])
        self.check_frame("inspector-fields", info=slot)
        page.select_option("#scope", "address-" + mint["freeze_authority"])
        self.assertEqual(page.locator(".node a").inner_text(), mint["freeze_authority"])
        self.assertIn("roleAddress=" + mint["freeze_authority"], page.url)
        self.check_frame("inspector-address", info=slot)
        page.click('#extensions button[value="transferHook"]')
        self.assertEqual(page.input_value("#scope"), "transferHook")
        self.check_text_bounds(".node a")
        page.click("#copy")
        page.wait_for_function("async () => (await navigator.clipboard.readText()).includes('transferHook.')")
        md = page.evaluate("navigator.clipboard.readText()")
        self.assertEqual(self.download("#markdown").decode(), md)
        self.assertIn("Included fields 2 of", md)
        self.assertEqual(json.loads(self.download("#download")), mint)
        page.click("#copyLink")
        page.wait_for_function("async () => await navigator.clipboard.readText() === location.href")
        self.check_frame("inspector-filter", info=slot + " transferHook, Markdown, JSON, link")
        with page.expect_response("**/api/inspect-rpc") as response:
            page.get_by_role("button", name="Jupiter v6").click()
        program = response.value.json()
        self.assertTrue(program["ok"], program)
        self.assertEqual(program["program_data_header_bytes"], 45)
        page.wait_for_selector("#report")
        self.assertIn(program["program_data"], page.inner_text("#facts"))
        self.assertEqual(page.locator(".node a").inner_text(), program["upgrade_authority"])
        self.check_text_bounds(".node a, #account, #facts a code")
        self.check_frame("inspector-program", info=f"Jupiter v6 slot {program['slot']}, ProgramData {program['program_data_slot']}")
        page.click("#rpcAddr")
        page.fill("#rpcAddr", "invalid")
        page.press("#rpcAddr", "Enter")
        page.wait_for_selector('#message:text("Base58")')
        self.assertFalse(page.is_visible("#report"))
        self.assertEqual(page.locator('#presets [aria-pressed=true]').count(), 0)
        self.check_frame("invalid-address", info=page.inner_text("#message"), full=False)

    def live_studio(self, width):
        page = self.page
        self.assertEqual(page.goto(self.harness.base_url).status, 200)
        page.wait_for_selector("#findingsList .attack-panel:visible")
        self.check_frame("studio", info=page.inner_text("#auditMeta"), full=False)
        page.click("#engBtnRust")
        page.wait_for_selector("#sevCounts .b-rust")
        if width == 1440:
            self.check_frame("studio-auditor", info=page.inner_text("#auditMeta"), full=False)
        if "Offline" in page.inner_text("#gpuStatusPill"):
            page.locator("#findingsList .gpu-help").first.click()
            self.assertIn("offline", page.inner_text("#offline_aud_0"))
            gpu_info = page.inner_text("#gpuStatusPill")
            self.check_frame("studio-attack-path-gpu", info=gpu_info)
        else:
            before_report = page.evaluate("JSON.stringify(LAST_AUDIT_REPORT)")
            with page.expect_response("**/api/gpu-triage", timeout=65000) as gpu_resp:
                page.click("#gpubtn_aud_0")
            gpu_data = gpu_resp.value.json()
            self.assertTrue(gpu_data.get("ok"), gpu_data)
            self.assertTrue(gpu_data.get("deterministic_engine_untouched"), gpu_data)
            self.assertEqual(gpu_data.get("cost_usd"), 0)
            self.assertIn(gpu_data.get("triage_verdict"), {"TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"})
            page.locator("#gpu_aud_0 .gpu-box-head strong").wait_for(timeout=15000)
            self.assertEqual(page.evaluate("JSON.stringify(LAST_AUDIT_REPORT)"), before_report)
            gpu_info = (
                f"{page.inner_text('#gpuStatusPill')} · "
                f"{gpu_data['triage_verdict']} ({gpu_data['latency_ms']} ms)"
            )
            page.locator("#findingsList").evaluate("el => el.classList.add('unbounded')")
            try:
                self.check_frame("studio-attack-path-gpu", info=gpu_info, through="#gpu_aud_0")
            finally:
                page.locator("#findingsList").evaluate("el => el.classList.remove('unbounded')")
        for button, name, marker in [
            ("Sec", "hardened", "#sevCounts .b-pass"),
            ("MultiFile", "multifile", "#sevCounts .b-file"),
            ("Token2022", "token2022", '#findingsList [data-rule="SOL-008"]'),
        ]:
            with page.expect_response("**/api/audit*") as result:
                page.click("#btnLoad" + button)
            self.assertEqual(result.value.status, 200)
            page.wait_for_selector(marker)
            page.wait_for_selector("#sevCounts .b-rust")
            if name == "token2022":
                page.wait_for_selector("#sevCounts .b-file", state="detached")
            self.assertEqual(page.get_attribute("#btnLoad" + button, "aria-pressed"), "true")
            self.check_frame("studio-preset-" + name, info=page.inner_text("#auditMeta"))
        self.assertIn(b"SOL-008", self.download("#btnExportMarkdown"))
        page.wait_for_selector("#exportStatus")
        self.check_frame("studio-export-markdown", info=page.inner_text("#exportStatus"))
        page.click("#tabBtnGithub")
        with page.expect_response("**/api/audit-github", timeout=60000) as response:
            page.click("#btnAuditGithub")
        result = response.value.json()
        self.assertTrue(result["ok"], result.get("error"))
        page.wait_for_selector("#ghSummaryGrid")
        page.wait_for_selector("#ghFindingsList .finding")
        self.assertIn(result["repo"]["commit_short"], page.inner_text("#ghSummaryGrid"))
        self.assertIn("Zero Critical", page.inner_text("#ghFindingsList"))
        self.check_frame("studio-github", info=page.inner_text("#ghSummaryGrid"), through="#ghFindingsList .finding:first-child")
        # Exercise known labeled fixtures in the project itself.
        page.fill("#ghUrl", "https://github.com/nhatdanhho9-wq/solguard-studio")
        page.fill("#ghSubdir", "benchmark/cases/sealevel_attacks/0-signer-authorization__insecure")
        with page.expect_response("**/api/audit-github", timeout=60000) as response:
            page.click("#btnAuditGithub")
        labeled = response.value.json()
        self.assertTrue(labeled["ok"], labeled.get("error"))
        page.wait_for_selector('#ghFindingsList [data-rule="SOL-001"]')
        self.assertIn(labeled["repo"]["commit_short"], page.inner_text("#ghSummaryGrid"))
        self.check_frame("studio-github-findings", info=page.inner_text("#ghSummaryGrid"),
                         through="#ghFindingsList .finding:first-child")
        for label in ("BONK", "PYUSD", "Jupiter v6"):
            with page.expect_response("**/api/inspect-rpc") as response:
                if label == "BONK":
                    page.click("#tabBtnRpc")
                else:
                    page.locator("#presetBtns").get_by_text(label, exact=True).click()
            data = response.value.json()
            self.assertTrue(data["ok"], data)
            page.wait_for_selector(f'#rpcSummary .v:text-is("{data["address"]}")')
            self.check_text_bounds("#rpcSummary .kv:first-child .v", single_line=width == 1440)
            name = {"BONK": "rpc", "PYUSD": "rpc-pyusd", "Jupiter v6": "rpc-jupiter"}[label]
            self.check_frame(name, info=page.inner_text("#rpcSummary"))

    if OUTPUT:
        def test_live_journeys(self):
            for width, height in CAPTURES:
                page = self.visit(width, height)
                if width == 1920:
                    page.goto(self.harness.base_url)
                    page.wait_for_selector("#findingsList .finding")
                    page.click("#tabBtnRpc")
                    page.wait_for_selector("#rpcSummary .kv:nth-child(2)")
                    self.check_frame("rpc", info=page.inner_text("#rpcSummary"))
                else:
                    self.live_studio(width)
                self.live_inspector()
                page.context.close()
            self.assertEqual(self.sources, source_hashes(), "Sources changed during capture")
