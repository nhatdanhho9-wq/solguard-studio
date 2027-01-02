"""Lock Demo Day slides 3 and 7 to the published benchmark and the 3-minute path."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DECK = (ROOT / "demo_submission" / "DEMO_DAY_DECK.html").read_text(encoding="utf-8")

QUICK = (
    "git clone https://github.com/nhatdanhho9-wq/solguard-studio.git "
    "&& cd solguard-studio && python3 solguard_cli.py scan "
    "benchmark/cases/solguard_extended --fix-preview"
)


def _plain(html: str) -> str:
    text = re.sub(r"<[^>]+>", "", html)
    return " ".join(text.replace("&amp;", "&").split())


class PitchSlideContract(unittest.TestCase):
    def test_slide3_matches_readme_corpus_column_and_92_case_timing(self) -> None:
        slide = DECK.split('data-title="92-Case Benchmark">', 1)[1].split("</section>", 1)[0]
        self.assertIn("111-File Corpus Noise", slide)
        self.assertNotIn("111-File Noise<", slide)
        for token in ("6 (147 ms)", "4 (1.83s)", "100.0%", "96.3%", "92/92"):
            self.assertIn(token, slide)
        lower = slide.lower()
        self.assertIn("92-case total", lower)
        self.assertIn("median/case", lower)
        self.assertIn("4.97 ms", slide)
        self.assertIn("6.52 ms", slide)
        self.assertIn("472 ms", slide)
        self.assertIn("632 ms", slide)
        self.assertIn("private corpus", lower)
        self.assertIn("skipped when that folder is absent", lower)
        # #B4: every numeric column (including cargo clippy Blocked cells) must carry class="num".
        clippy_row = re.search(r"<tr>\s*<td>cargo clippy</td>(.*?)</tr>", slide, re.S)
        self.assertIsNotNone(clippy_row)
        self.assertEqual(clippy_row.group(1).count('<td class="num">Blocked</td>'), 3)
        self.assertNotIn("<td>Blocked</td>", clippy_row.group(1))

    def test_slide4_overflow_checks_note_uses_suppressed_not_cleared(self) -> None:
        slide = DECK.split('data-title="Real Protocols">', 1)[1].split("</section>", 1)[0]
        self.assertIn("suppressed", slide.lower())
        self.assertIn("panics on wrap", slide.lower())
        self.assertNotIn("cleared", slide.lower())

    def test_slide5_rust_auto_discovery_includes_local_bin(self) -> None:
        slide = DECK.split('data-title="DX & Inspector">', 1)[1].split("</section>", 1)[0]
        for token in ("solguard-ast", "PATH", "~/.cargo/bin", "~/.local/bin", "workspace"):
            self.assertIn(token, slide)

    def test_three_minute_copy_is_python_stdlib_not_the_full_gate(self) -> None:
        slide = DECK.split('data-title="Founder Fit">', 1)[1].split("</section>", 1)[0]
        three = slide.split("Try SolGuard in 3 minutes", 1)[1]
        command_html = re.search(r'<div class="cmd-strip"[^>]*>(.*?)</div>', three, re.S)
        self.assertIsNotNone(command_html)
        command = _plain(command_html.group(1))
        self.assertEqual(command, QUICK)
        for banned in ("playwright", "venv", "cargo", "npm", "verify.sh", "chromium"):
            self.assertNotIn(banned, command.lower())
        self.assertLess(three.lower().find("python 3.11+"), three.lower().find("bash verify.sh"))
        self.assertLess(three.find("cmd-strip"), three.find("bash verify.sh"))
        for token in (
            "Python 3.11+",
            ".venv",
            "Node.js",
            "Rust",
            "Cargo",
            "Playwright",
            "Chromium",
            "bash verify.sh",
            "Chrome",
            "solguard-ast",
            "PATH",
        ):
            self.assertIn(token, slide)
        self.assertNotIn("solguard.cliDir", slide)
        plain_slide = _plain(slide)
        self.assertIn("Installing Rust/Cargo is optional when using Python alone or when solguard-ast is already on PATH", plain_slide)
        self.assertNotIn("Rust syn 2.0 stays optional when solguard-ast", plain_slide)


if __name__ == "__main__":
    unittest.main()
