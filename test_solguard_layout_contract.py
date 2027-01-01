"""Lock the Demo Day command and mobile-table rules the vision review rejected."""
from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent


def _rule(css: str, selector: str) -> str:
    start = css.index(selector)
    return css[start:css.index("}", start)]


class TestLayoutContract(unittest.TestCase):
    def test_commands_stay_on_one_token_line(self) -> None:
        index = (ROOT / "index.html").read_text(encoding="utf-8")
        deck = (ROOT / "demo_submission" / "DEMO_DAY_DECK.html").read_text(encoding="utf-8")
        for name, block in (
            ("cmd-box", _rule(index, ".cmd-box {")),
            ("term", _rule(index, "pre.term {")),
            ("cmd-strip", _rule(deck, ".cmd-strip {")),
        ):
            compact = "".join(block.split())
            self.assertIn("white-space:pre", compact, name)
            self.assertNotIn("anywhere", block, name)
            self.assertNotIn("pre-wrap", block, name)

    def test_mobile_table_keeps_value_beside_label(self) -> None:
        deck = (ROOT / "demo_submission" / "DEMO_DAY_DECK.html").read_text(encoding="utf-8")
        last = _rule(deck, ".table-wrap td:last-child { grid-template-columns")
        self.assertIn("36%", last)
        self.assertNotIn("1fr;", last.replace("minmax(0, 1fr)", ""))
        self.assertIn("SOL\\u2011", deck)

    def test_mobile_command_and_rule_ids_stay_intact(self) -> None:
        import threading
        from http.server import ThreadingHTTPServer

        from playwright.sync_api import sync_playwright

        from server import SolGuardHandler
        from test_ui_playwright import _launch_chromium

        server = ThreadingHTTPServer(("127.0.0.1", 0), SolGuardHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.server_close)
        probe = """
        () => {
          const broken = [];
          const range = document.createRange();
          for (const el of document.querySelectorAll('.cmd-strip, .table-wrap td span')) {
            const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
            const texts = [];
            while (walker.nextNode()) texts.push(walker.currentNode);
            for (const node of texts) {
              const value = node.nodeValue || '';
              for (const token of value.match(/--[\\w-]+|rust-syn|SOL\\u2011\\d{3}|verify\\.sh/g) || []) {
                const at = value.indexOf(token);
                range.setStart(node, at);
                range.setEnd(node, at + token.length);
                if (range.getClientRects().length > 1) broken.push(token);
              }
            }
          }
          const nav = document.querySelector('.nav').getBoundingClientRect();
          const cmd = document.querySelector('.cmd-strip').getBoundingClientRect();
          return {
            broken,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            commandAboveNav: cmd.height > 0 && cmd.bottom <= nav.top + 1,
          };
        }
        """
        with sync_playwright() as pw:
            browser = _launch_chromium(pw)
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.goto(f"http://127.0.0.1:{server.server_port}/pitch", wait_until="networkidle")
            page.evaluate("show(2)")
            bench = page.evaluate(probe)
            page.evaluate("show(6)")
            founder = page.evaluate(probe)
            browser.close()
        self.assertEqual(bench["broken"], [])
        self.assertEqual(bench["overflow"], 0)
        self.assertEqual(founder["broken"], [])
        self.assertEqual(founder["overflow"], 0)
        self.assertTrue(founder["commandAboveNav"], founder)


if __name__ == "__main__":
    unittest.main()
