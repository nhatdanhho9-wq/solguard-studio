#!/usr/bin/env python3
"""Hard gate for Judge #B11.

Wall-clock in benchmark/RESULTS.md must name the engine, the corpus, and the
saved run. Accuracy F1 may match across runs. Milliseconds may not be merged.
"""
from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
RESULTS_MD = ROOT / "benchmark" / "RESULTS.md"
RESULTS_JSON = ROOT / "benchmark" / "results.json"
EXTERNAL_JSON = ROOT / "benchmark" / "external" / "external_comparison.json"

STALE_TIMINGS = ("504.52", "1670.81")
LEDGER_HEADING = "### D. Wall-clock ledger"


def _mix(counts: dict) -> str:
    return ", ".join(f"{rule}:{counts[rule]}" for rule in sorted(counts))


def _ms(value: float) -> str:
    return f"{value:.2f}"


def _ledger_rows(section: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in section.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        if len(cells) != 7 or cells[0] in {"Run", ""} or set(cells[0]) <= set("-: "):
            continue
        rows.append(cells)
    return rows


class TimingLedger(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = RESULTS_MD.read_text(encoding="utf-8")
        cls.labeled = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
        cls.external = json.loads(EXTERNAL_JSON.read_text(encoding="utf-8"))
        cls.tools = {row["id"]: row for row in cls.external["tools"]}

    def test_orphan_timings_and_false_identity_claim_are_gone(self) -> None:
        for stale in STALE_TIMINGS:
            self.assertNotIn(stale, self.report)
        self.assertNotIn("reconciles identically", self.report)

    def test_ledger_rows_match_engine_corpus_and_run(self) -> None:
        self.assertIn(LEDGER_HEADING, self.report)
        section = self.report.split(LEDGER_HEADING, 1)[1].split("\n## 1.", 1)[0]
        rust = self.tools["solguard-rust-ast"]
        python = self.tools["solguard"]
        rust_corpus = rust["real_corpus"]
        python_corpus = python["real_corpus"]
        labeled_corpus = self.labeled["real_corpus"]
        external_at = self.external["generated_at"]
        labeled_at = self.labeled["generated_at"]
        expected = [
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                external_at,
                "solguard-rust-ast",
                "labeled-92",
                _ms(rust["metrics"]["total_elapsed_ms"]),
                "n/a",
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                external_at,
                "solguard-rust-ast",
                "real-corpus-111",
                _ms(rust_corpus["elapsed_ms"]),
                f"{rust_corpus['total_findings']} ({_mix(rust_corpus['by_rule'])})",
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                external_at,
                "solguard",
                "labeled-92",
                _ms(python["metrics"]["total_elapsed_ms"]),
                "n/a",
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                external_at,
                "solguard",
                "real-corpus-111",
                _ms(python_corpus["elapsed_ms"]),
                f"{python_corpus['total_findings']} ({_mix(python_corpus['by_rule'])})",
            ],
            [
                "python-labeled-rerun",
                "benchmark/results.json",
                labeled_at,
                "python-stdlib",
                "labeled-92",
                _ms(self.labeled["elapsed_ms"]),
                "n/a",
            ],
            [
                "python-labeled-rerun",
                "benchmark/results.json",
                labeled_at,
                "python-stdlib",
                "real-corpus-111",
                _ms(labeled_corpus["elapsed_ms"]),
                f"{labeled_corpus['total_findings']} ({_mix(labeled_corpus['rule_counts'])})",
            ],
        ]
        self.assertEqual(_ledger_rows(section), expected)
        self.assertIn(_ms(rust["metrics"]["median_case_ms"]), section)
        self.assertIn(_ms(python["metrics"]["median_case_ms"]), section)
        self.assertIn("1.83s", section)
        self.assertIn("147 ms", section)
        self.assertIn(_ms(python_corpus["elapsed_ms"]), section)
        self.assertIn(_ms(rust_corpus["elapsed_ms"]), section)
        self.assertIn("python-labeled-rerun", section)

    def test_section_1_names_every_saved_solguard_wall_clock(self) -> None:
        section = self.report.split("## 1.", 1)[1].split("## 2.", 1)[0]
        rust = self.tools["solguard-rust-ast"]
        python = self.tools["solguard"]
        for value in (
            rust["metrics"]["total_elapsed_ms"],
            rust["real_corpus"]["elapsed_ms"],
            python["metrics"]["total_elapsed_ms"],
            python["real_corpus"]["elapsed_ms"],
            self.labeled["elapsed_ms"],
            self.labeled["real_corpus"]["elapsed_ms"],
        ):
            self.assertIn(_ms(value), section)
        self.assertIn(str(rust["real_corpus"]["total_findings"]), section)
        self.assertIn(str(python["real_corpus"]["total_findings"]), section)

    def test_results_json_notes_copy_the_external_run(self) -> None:
        rust = self.tools["solguard-rust-ast"]
        python = self.tools["solguard"]
        notes = {
            row["tool"]: row["notes"] for row in self.labeled["external_tool_comparison"]
        }
        rust_note = next(text for name, text in notes.items() if "Rust syn" in name)
        python_note = next(text for name, text in notes.items() if "Python Stdlib" in name)
        self.assertIn(f"{_ms(rust['metrics']['total_elapsed_ms'])} ms", rust_note)
        self.assertIn(
            f"real_corpus: {rust['real_corpus']['total_findings']} findings",
            rust_note,
        )
        self.assertIn(f"{_ms(python['metrics']['total_elapsed_ms'])} ms", python_note)
        self.assertIn(
            f"real_corpus: {python['real_corpus']['total_findings']} findings",
            python_note,
        )


if __name__ == "__main__":
    unittest.main()
