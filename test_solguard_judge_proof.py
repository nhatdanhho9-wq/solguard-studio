"""Hard gate for Judge-Codex #B1 and #B2: sourced market links and fresh slide PNGs."""
from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
DECK = ROOT / "demo_submission" / "DEMO_DAY_DECK.html"
EVIDENCE = ROOT / "evidence"

SLIDE_STEMS = (
    "pitch-overview",
    "pitch-problem",
    "pitch-benchmark",
    "pitch-protocols",
    "pitch-dx",
    "pitch-market",
    "pitch-founder",
    "pitch-all",
)
SIZES = ("1440x900", "390x844")

SOURCE_URLS = (
    "https://blog.colosseum.com/announcing-the-winners-of-the-solana-cypherpunk-hackathon/",
    "https://www.coindesk.com/tech/2024/12/12/solana-was-the-biggest-draw-for-new-crypto-developers-in-2024-electric-capital",
    "https://crates.io/crates/anchor-lang",
)


class TestJudgeProof(unittest.TestCase):
    def test_slide_six_cites_three_public_counts(self) -> None:
        slide = DECK.read_text(encoding="utf-8").split('data-title="Market & GTM">', 1)[1].split("</section>", 1)[0]
        for url in SOURCE_URLS:
            self.assertIn(url, slide)
        for fact in ("1,576", "9,000", "7,625", "8,933,158", "1,549,464", "5–10"):
            self.assertIn(fact, slide)
        self.assertIn("does not replace", slide.lower())

    def test_both_viewports_have_slide_and_all_slides_pngs(self) -> None:
        for stem in SLIDE_STEMS:
            for size in SIZES:
                path = EVIDENCE / f"{stem}-{size}.png"
                data = path.read_bytes()
                self.assertTrue(data.startswith(b"\x89PNG"), path.name)
                self.assertGreater(len(data), 8_000, path.name)


if __name__ == "__main__":
    unittest.main()
