"""Self-serve presentation checks. Set SOLGUARD_PITCH_PROOF to capture PNGs."""
import hashlib
import json
import os
from pathlib import Path
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

from playwright.sync_api import sync_playwright
from inspector_server import Handler
from server import SolGuardHandler
from test_ui_playwright import _launch_chromium

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "demo_submission/DEMO_DAY_DECK.html"
SLIDES = ("overview", "problem", "benchmark", "protocols", "dx", "market", "founder")
SOURCE = "https://blog.colosseum.com/announcing-the-winners-of-the-solana-cypherpunk-hackathon/"


class TestPitch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ports = []
        for handler in (Handler, SolGuardHandler):
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            cls.ports.append(server.server_port)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cls.addClassCleanup(thread.join, 3)
            cls.addClassCleanup(server.server_close)
            cls.addClassCleanup(server.shutdown)

    def test_pitch_http(self):
        for port in self.ports:
            for path in ("/pitch", "/pitch?slide=6", "/pitch/missing"):
                for method in ("GET", "HEAD"):
                    with self.subTest(port=port, path=path, method=method):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn.request(method, path)
                            response = conn.getresponse()
                            content = response.read()
                            self.assertEqual(response.status, 404 if path.endswith("missing") else 200)
                            if response.status == 200:
                                self.assertEqual(response.getheader("Content-Type"), "text/html; charset=utf-8")
                                self.assertEqual(content, DECK.read_bytes() if method == "GET" else b"")
                        finally:
                            conn.close()

    def test_market_citation(self):
        slide = DECK.read_text().split('data-title="Market & GTM">', 1)[1].split("</section>")[0]
        for fact in (SOURCE, "1,576", "9,000", "2025", "5–10"):
            self.assertIn(fact, slide)

    def test_rendered_gallery(self):
        head = (ROOT / "README.md").read_text().split("## Install-Free Quickstart")[0]
        self.assertIn("](demo_submission/PITCH.md)", head)
        gallery = (ROOT / "demo_submission/PITCH.md").read_text()
        for name in SLIDES:
            path = f"../evidence/pitch-{name}-1440x900.png"
            self.assertIn(f"]({path})", gallery)
        proof = Path(os.environ.get("SOLGUARD_PITCH_PROOF", ROOT / "evidence"))
        report = json.loads((proof / "viewport-report.json").read_text())
        self.assertEqual(report["deck_sha256"], hashlib.sha256(DECK.read_bytes()).hexdigest(),
                         "Deck changed. Refresh with SOLGUARD_PITCH_PROOF=evidence python3 -m unittest test_solguard_pitch")
        for size in ("1440x900", "390x844"):
            for name in (*SLIDES, "all"):
                filename = f"pitch-{name}-{size}.png"
                with self.subTest(filename=filename):
                    data = (proof / filename).read_bytes()
                    self.assertTrue(data.startswith(b"\x89PNG"))
                    entry = next(row for row in report["captures"] if row["file"] == filename)
                    self.assertEqual(entry["sha256"], hashlib.sha256(data).hexdigest())

    def capture(self, page, name, full=False):
        metrics = page.evaluate("""() => {
          const root = document.documentElement;
          const bars = [...document.querySelectorAll(
            '.header-badges, .workbench-nav, .top-actions, .nav')];
          const clipped = [];
          for (const bar of bars) {
            const r = bar.getBoundingClientRect();
            for (const el of bar.children) {
              const b = el.getBoundingClientRect();
              if (!b.width) continue;
              if (b.left < Math.max(0, r.left) - .5 ||
                  b.right > Math.min(innerWidth, r.right) + .5 ||
                  el.scrollWidth > el.clientWidth + 1)
                clipped.push(el.id || el.className);
            }
          }
          return {overflow_px: root.scrollWidth - root.clientWidth,
            internal_px: Math.max(0, ...[...bars, ...document.querySelectorAll('.slide, .table-wrap')]
              .map(b => b.scrollWidth - b.clientWidth)), clipped};
        }""")
        self.assertEqual(metrics, dict(overflow_px=0, internal_px=0, clipped=[]), name)
        filename = f"{name}-{self.size}.png"
        if self.output:
            png = page.screenshot(path=Path(self.output) / filename, full_page=full, animations="disabled")
            if name == "pitch-overview":
                (Path(self.output) / f"pitch-{self.size}.png").write_bytes(png)
        self.assertEqual(self.errors, [])
        self.records.append(dict(file=filename, sha256=hashlib.sha256(png).hexdigest() if self.output else None,
                                 route=page.url[len(self.base):],
                                 server=self.server, javascript=name != "home",
                                 errors=list(self.errors), **metrics))

    def test_layout(self):
        self.output = os.environ.get("SOLGUARD_PITCH_PROOF")
        self.records = []
        with sync_playwright() as pw:
            browser = _launch_chromium(pw)
            for width, height in ((1440, 900), (390, 844)):
                self.size = f"{width}x{height}"
                for index, path in ((1, "/"), (1, "/inspector"), (0, "/inspector")):
                    self.server = ("standalone", "studio")[index]
                    with self.subTest(size=self.size, server=self.server, route=path):
                        self.base = f"http://127.0.0.1:{self.ports[index]}"
                        # Studio auto-starts analysis. Check the static navigation separately.
                        page = browser.new_page(viewport=dict(width=width, height=height),
                                                java_script_enabled=path != "/")
                        page.set_default_timeout(5000)
                        self.errors = []
                        page.on("pageerror", lambda e: self.errors.append(str(e)))
                        page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
                        try:
                            response = page.goto(self.base + path, wait_until="networkidle")
                            self.assertEqual(response.status, 200)
                            self.capture(page, ("standalone-inspector" if not index else "inspector")
                                         if path != "/" else "home")
                            link = page.locator("#pitchDeckLink")
                            self.assertTrue(link.is_visible())
                            self.assertEqual(link.get_attribute("href"), "/pitch")
                            link.click()
                            page.wait_for_url(self.base + "/pitch")
                            self.assertEqual(self.errors, [])
                            if path == "/inspector" and index:
                                for n, name in enumerate(SLIDES, 1):
                                    self.assertEqual(page.inner_text("#counter"), f"{n} / 7")
                                    self.capture(page, "pitch-" + name)
                                    if n < 7:
                                        page.click("#btnNext")
                                page.click("#btnToggleMode")
                                self.assertEqual(page.locator(".slide:visible").count(), 7)
                                self.capture(page, "pitch-all", full=True)
                                page.click("#btnToggleMode")
                                self.assertEqual(page.inner_text("#counter"), "7 / 7")
                            elif not index:
                                self.assertEqual(page.inner_text("#counter"), "1 / 7")
                        finally:
                            page.close()
            browser.close()
        if self.output:
            report = {"deck_sha256": hashlib.sha256(DECK.read_bytes()).hexdigest(), "captures": self.records}
            (Path(self.output) / "viewport-report.json").write_text(json.dumps(report, indent=2) + "\n")

