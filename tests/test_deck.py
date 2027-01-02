"""Exercise the judge-facing deck against the published measurements and real server."""
import json
from http.server import ThreadingHTTPServer
from pathlib import Path
import re
import threading
import unittest

from playwright.sync_api import sync_playwright

from server import SolGuardHandler
from test_ui_playwright import _launch_chromium


class DeckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server = ThreadingHTTPServer(("127.0.0.1", 0), SolGuardHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join, 3)
        cls.addClassCleanup(server.server_close)
        cls.addClassCleanup(server.shutdown)
        cls.url = f"http://127.0.0.1:{server.server_port}/pitch"
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = _launch_chromium(pw)
        cls.addClassCleanup(cls.browser.close)

    def slide(self, number, width=390, height=844):
        page = self.browser.new_page(viewport=dict(width=width, height=height))
        self.addCleanup(page.close)
        self.assertEqual(page.goto(f"{self.url}?slide={number}").status, 200)
        self.assertEqual(page.inner_text("#counter"), f"{number} / 7")
        return page

    def test_readme_criterion_links_open_the_named_slide(self):
        readme = Path(__file__).resolve().parents[1] / "README.md"
        intro = readme.read_text(encoding="utf-8").split("### Reproduce", 1)[0]
        links = re.findall(r"\[([^\]]+)\]\(https://solguard\.dtmino\.com/pitch\?slide=(\d+)\)", intro)
        self.assertEqual([label for label, _ in links],
                         ["Problem & Solution", "Market Size & Go-to-Market", "Founder Fit"])
        for label, number in links:
            with self.subTest(criterion=label):
                page = self.slide(number)
                heading = page.locator(".slide.active .eyebrow").inner_text()
                self.assertIn(label.casefold(), heading.casefold())

    def test_protocols_match_measured_engines(self):
        artifact = Path(__file__).resolve().parents[1] / "demo_submission/real_world_audit_results.json"
        repos = json.loads(artifact.read_text())["repos"]
        rows = self.slide(4).locator(".slide.active tbody tr")
        self.assertEqual(rows.count(), len(repos))
        for repo in repos:
            with self.subTest(repo=repo["repo"]):
                row = rows.filter(has_text=repo["repo"])
                self.assertEqual(row.count(), 1)
                cells = row.locator("td").all_text_contents()
                self.assertEqual(cells[4].split()[0], str(repo["total_findings"]))
                self.assertEqual(cells[5].split()[0], str(repo["rust_ast_audit"]["total_findings"]))
                if repo["repo"] == "orca-so/whirlpools":
                    note = cells[-1]
                    self.assertRegex(note, r"Python[^.]*284[^.]*221")
                    self.assertRegex(note, r"Rust[^.]*160")
                    for token in ("#[error_code]", "pinned CPI"):
                        self.assertIn(token, note)
                    self.assertNotIn(";", note)

    def test_benchmark_numeric_columns_align_right_on_desktop(self):
        page = self.slide(3, 1440, 900)
        misaligned = page.evaluate("""() => {
            const table = document.querySelector('.slide.active table');
            const numCols = [...table.tHead.rows[0].cells]
                .map((th, i) => th.classList.contains('num') ? i : -1)
                .filter(i => i >= 0);
            const bad = [];
            for (const row of table.tBodies[0].rows) {
                const label = row.cells[0].innerText.trim();
                for (const col of numCols) {
                    const td = row.cells[col];
                    const align = getComputedStyle(td).textAlign;
                    if (!td.classList.contains('num') || align !== 'right') {
                        bad.push({label, col, text: td.innerText.trim(), className: td.className, align});
                    }
                }
            }
            return bad;
        }""")
        self.assertEqual(misaligned, [], f"Misaligned numeric cells on Slide 3: {misaligned}")

    def test_extension_save_path(self):
        text = self.slide(5).locator(".slide.active .card").first.inner_text()
        for token in ("open", "save", "Problems", "Ready", "solguard-ast", "PATH", "~/.cargo/bin", "~/.local/bin", "Python 3.11"):
            self.assertIn(token, text)
        self.assertNotIn("solguard.cliDir", text)
        self.assertNotRegex(text, r"before saving|while developers edit")
        self.assertIn("bundled Python", text)
        self.assertIn("For Rust", text)

    def test_engine_label_follows_visible_selector(self):
        for width, height in ((390, 844), (1440, 900)):
            with self.subTest(width=width):
                page = self.browser.new_page(viewport=dict(width=width, height=height))
                self.addCleanup(page.close)
                page.goto(self.url.removesuffix("/pitch"))
                page.wait_for_selector("#findingsList .finding")
                pill = page.locator("#rustEnginePill")
                self.assertIn("Python", pill.inner_text())
                page.click("#tabBtnGithub")
                engine = page.locator("#ghEngine")
                if page.is_enabled("#engBtnRust"):
                    self.assertEqual(engine.input_value(), "rust-syn")
                    self.assertIn("Active: Rust", pill.inner_text())
                    engine.select_option("python")
                    self.assertIn("Active: Python", pill.inner_text())
                    engine.select_option("rust-syn")
                    self.assertIn("Active: Rust", pill.inner_text())
                else:
                    self.assertEqual(engine.input_value(), "python")
                    self.assertTrue(engine.locator("option[value=rust-syn]").is_disabled())
                page.click("#tabBtnAudit")
                self.assertIn("Active: Python", pill.inner_text())
                page.click("#tabBtnTests")
                instructions = page.locator("#panel-tests .card").first.inner_text()
                for token in ("Python 3.11+", "bundled engine", "Auto mode detects", "solguard-ast", "solguard.rustBin", "solguard.cliDir"):
                    self.assertIn(token, instructions)

    def test_setup_and_copy(self):
        for width, height in ((390, 844), (1440, 900)):
            with self.subTest(width=width):
                page = self.slide(7, width, height)
                page.context.grant_permissions(["clipboard-write", "clipboard-read"])
                command = page.locator(".cmd-strip")
                self.assertEqual(command.evaluate("el => el.scrollWidth - el.clientWidth"), 0)
                box = command.bounding_box()
                self.assertLessEqual(box["y"] + box["height"], page.locator(".nav").bounding_box()["y"])
                self.assertTrue(command.evaluate("""el => {
                    const range = document.createRange();
                    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
                    while (walker.nextNode()) {
                        const node = walker.currentNode;
                        for (const match of node.data.matchAll(/[a-z0-9]+(?:-[a-z0-9]+)+/gi)) {
                            range.setStart(node, match.index);
                            range.setEnd(node, match.index + match[0].length);
                            if (range.getClientRects().length > 1) return false;
                        }
                    }
                    return true;
                }"""), "Hyphenated path segment split across lines")
                for token in ("Node.js", "Rust", "Cargo", "Python", "Playwright", ".venv", "Chrome", "Chromium"):
                    self.assertIn(token, page.inner_text(".slide.active"))
                slide_text = page.inner_text(".slide.active")
                self.assertIn("Installing Rust/Cargo is optional", slide_text)
                self.assertNotIn("Rust syn 2.0 stays optional when solguard-ast", slide_text)
                page.click("#copyCommand")
                page.wait_for_selector('#copyCommand:text-is("Copied")')
                copied = page.evaluate("navigator.clipboard.readText()")
                self.assertEqual(copied,
                                 "git clone https://github.com/nhatdanhho9-wq/solguard-studio.git "
                                 "&& cd solguard-studio && python3 solguard_cli.py scan "
                                 "benchmark/cases/solguard_extended --fix-preview")
                for banned in ("playwright", "venv", "cargo", "verify.sh"):
                    self.assertNotIn(banned, copied)

    def test_clipboard_denied_selects_full_command(self):
        page = self.slide(7)
        page.context.grant_permissions([])
        page.click("#copyCommand")
        page.wait_for_selector('#copyCommand:has-text("manually")', timeout=3000)
        self.assertEqual(page.evaluate("getSelection().toString()"), page.text_content(".cmd-strip"))
