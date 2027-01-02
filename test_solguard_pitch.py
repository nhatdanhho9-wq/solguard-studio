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


def source_hashes():
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in ("index.html", "inspector.html")}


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
                                if port == self.ports[1] or method == "HEAD":
                                    self.assertEqual(content, DECK.read_bytes() if method == "GET" else b"")
                                else:
                                    self.assertIn(b'id="deckStudioLink" href="https://solguard.dtmino.com/"', content)
                                    self.assertEqual(content.count(b'href="/downloads/solguard-vscode-2.0.0.vsix"'), 2)
                                    self.assertNotIn(b'href="/"', content)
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
        self.assertCountEqual(
            [row["file"] for row in report["captures"]],
            [f"{name}-{size}.png" for size in ("1440x900", "390x844")
             for name in ("home", "gpu-offline-help", "inspector", "standalone-inspector",
                          *(f"pitch-{slide}" for slide in (*SLIDES, "all")))],
        )
        self.assertEqual(report["source_sha256"], source_hashes(),
                         "Refresh Studio and Inspector screenshots with SOLGUARD_PITCH_PROOF=evidence.")
        seen_hashes = {}
        for row in report["captures"]:
            self.assertEqual(row["internal_px"], 0)
            self.assertEqual(row["clipped"], [])
            self.assertTrue(row["javascript"])
            self.assertFalse(row["errors"])
            self.assertEqual(row["overflow_px"], 0)
            raw = (proof / row["file"]).read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n") and raw.endswith(b"IEND\xaeB`\x82"), row["file"])
            digest = hashlib.sha256(raw).hexdigest()
            self.assertEqual(row["sha256"], digest)
            self.assertNotIn(digest, seen_hashes, f"Duplicate PNG bytes: {row['file']} == {seen_hashes.get(digest)}")
            seen_hashes[digest] = row["file"]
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
            # In a full document capture, pin the sticky footer to the document end.
            # No content or control is hidden. Live geometry is checked above.
            style = ".nav { position: static !important; }" if full and name.startswith("pitch-") and (
                self.size == "390x844" or name == "pitch-all") else None
            png = page.screenshot(path=Path(self.output) / filename, full_page=full,
                                  style=style, animations="disabled")
            if name == "pitch-all":
                (Path(self.output) / f"pitch-all-slides-{self.size}.png").write_bytes(png)
            if name.startswith("pitch-") and name[6:] in SLIDES:
                alias = Path(self.output) / f"pitch-slide-{SLIDES.index(name[6:]) + 1}-{self.size}.png"
                if alias.exists():
                    alias.write_bytes(png)
            if name == "pitch-overview":
                (Path(self.output) / f"pitch-{self.size}.png").write_bytes(png)
        self.assertEqual(self.errors, [])
        self.records.append(dict(file=filename, state=name, viewport=self.size,
                                 sha256=hashlib.sha256(png).hexdigest() if self.output else None,
                                 route=page.url[len(self.base):],
                                 server=self.server, javascript=True,
                                 errors=list(self.errors), **metrics))

    def capture_gpu_offline_help(self, browser, width, height):
        offline_page = browser.new_page(viewport=dict(width=width, height=height))
        offline_page.set_default_timeout(20000)
        saved_errors = self.errors
        self.errors = []
        offline_page.on("pageerror", lambda e: self.errors.append(str(e)))
        offline_page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        try:
            def force_offline(route):
                upstream = route.fetch()
                payload = upstream.json()
                payload["gpu_triage"] = {"ready": False, "status": "offline"}
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(payload),
                )

            offline_page.route("**/api/health", force_offline)
            response = offline_page.goto(self.base + "/", wait_until="networkidle")
            self.assertEqual(response.status, 200)
            offline_page.wait_for_selector("#findingsList .finding")
            offline_page.wait_for_selector("#accountGraphCards .graph-field")
            self.assertIn("Offline", offline_page.inner_text("#gpuStatusPill"))
            self.assertEqual(offline_page.locator('#findingsList [id^="gpubtn_"]:visible').count(), 1)
            self.assertTrue(offline_page.locator('#findingsList [id^="gpubtn_"]:visible').first.is_disabled())
            self.assertEqual(offline_page.locator("#findingsList .gpu-disclosure:visible").count(), 0)
            help_btn = offline_page.locator("#findingsList .gpu-help:visible")
            self.assertEqual(help_btn.count(), 1)
            help_btn.first.click()
            self.assertEqual(help_btn.first.get_attribute("aria-expanded"), "true")
            self.assertTrue(offline_page.locator("#offline_aud_0").is_visible())
            offline_text = offline_page.inner_text("#offline_aud_0")
            self.assertIn("offline", offline_text.lower())
            self.assertIn("No code was sent", offline_text)
            self.assertIn("Static findings remain available", offline_text)
            offline_page.evaluate("scrollTo({top:0, left:0, behavior:'instant'})")
            self.capture(offline_page, "gpu-offline-help", full=True)
        finally:
            self.errors = saved_errors
            offline_page.close()

    def test_layout(self):
        self.output = os.environ.get("SOLGUARD_PITCH_PROOF")
        sources = source_hashes()
        self.records = []
        with sync_playwright() as pw:
            browser = _launch_chromium(pw)
            for width, height in ((1440, 900), (390, 844)):
                self.size = f"{width}x{height}"
                for index, path in ((1, "/"), (1, "/inspector"), (0, "/inspector")):
                    self.server = ("standalone", "studio")[index]
                    with self.subTest(size=self.size, server=self.server, route=path):
                        self.base = f"http://127.0.0.1:{self.ports[index]}"
                        page = browser.new_page(viewport=dict(width=width, height=height))
                        page.set_default_timeout(20000)
                        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
                        self.errors = []
                        page.on("pageerror", lambda e: self.errors.append(str(e)))
                        page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
                        try:
                            response = page.goto(self.base + path, wait_until="networkidle")
                            self.assertEqual(response.status, 200)
                            if path == "/":
                                page.wait_for_selector("#findingsList .finding")
                                page.wait_for_selector("#accountGraphCards .graph-field")
                                self.assertTrue(page.input_value("#code").strip())
                                self.assertTrue(page.inner_text("#scoreNum").strip().isdigit())
                                self.assertNotIn("checking", page.inner_text("#gpuStatusPill"))
                                self.assertNotIn("`", page.inner_text("#findingsList"))
                                self.assertEqual(page.locator("#code, .graph-field > span:first-child")
                                                 .evaluate_all("xs => xs.filter(x=>x.scrollWidth>x.clientWidth+1).length"), 0)
                                if "Offline" in page.inner_text("#gpuStatusPill"):
                                    self.assertTrue(page.locator('[id^="gpubtn_"]').first.is_disabled())
                            else:
                                self.assertEqual(page.get_attribute("#studioLink", "href"),
                                                 "/" if index else "https://solguard.dtmino.com/")
                                # Exercise a second real preset on standalone. With no RPC
                                # connectivity both servers otherwise render the same error.
                                preset = "PYUSD" if index else "Jupiter v6"
                                button = page.get_by_role("button", name=preset, exact=True)
                                if not index:
                                    with page.expect_response("**/api/inspect-rpc") as response:
                                        button.click()
                                    self.assertEqual(response.value.status, 200)
                                page.wait_for_function("""() => !document.querySelector('#report').hidden ||
                                    /^(?!Reading finalized).+/.test(document.querySelector('#message').innerText.trim())""")
                                self.assertEqual(page.input_value("#rpcAddr"), button.get_attribute("value"))
                            self.capture(page, ("standalone-inspector" if not index else "inspector")
                                         if path != "/" else "home", full=True)
                            if path == "/" and index:
                                self.capture_gpu_offline_help(browser, width, height)
                            link = page.locator("#pitchDeckLink")
                            self.assertTrue(link.is_visible())
                            self.assertEqual(link.get_attribute("href"), "/pitch")
                            link.click()
                            page.wait_for_url(self.base + "/pitch")
                            self.assertEqual(self.errors, [])
                            if path == "/inspector" and index:
                                for n, name in enumerate(SLIDES, 1):
                                    self.assertEqual(page.inner_text("#counter"), f"{n} / 7")
                                    self.capture(page, "pitch-" + name, full=True)
                                    if width == 390:
                                        self.assertTrue(page.eval_on_selector(".slide.active",
                                            "s => s.scrollHeight <= s.clientHeight + 1"))
                                    if n == 7:
                                        page.click("#copyCommand")
                                        self.assertEqual(page.evaluate("navigator.clipboard.readText()"),
                                                         page.text_content(".cmd-strip"))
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
            self.assertEqual(sources, source_hashes(), "Studio or Inspector changed during capture")
            report = {"deck_sha256": hashlib.sha256(DECK.read_bytes()).hexdigest(),
                      "source_sha256": sources, "captures": self.records}
            (Path(self.output) / "viewport-report.json").write_text(json.dumps(report, indent=2) + "\n")

