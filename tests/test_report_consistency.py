#!/usr/bin/env python3
"""Hard gate for Judge #B7.

The current corpus ledger in BENCHMARK_REPORT.md must match, per saved run:
benchmark/RESULTS.md §0.D, benchmark/results.json,
benchmark/external/external_comparison.json, and the SolGuard
_real_corpus.log files. The 2026-12-25 snapshot stays below the
SUPERSEDED appendix heading.
"""
from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
REPORT = ROOT / "BENCHMARK_REPORT.md"
RESULTS_MD = ROOT / "benchmark" / "RESULTS.md"
RESULTS_JSON = ROOT / "benchmark" / "results.json"
EXTERNAL_JSON = ROOT / "benchmark" / "external" / "external_comparison.json"
LOGS = ROOT / "benchmark" / "external" / "logs"
GENERATOR = ROOT / "benchmark" / "run_benchmark.py"

APPENDIX = "## Appendix A — SUPERSEDED 2026-12-25 snapshot"
LEDGER_HEADING = "## Current corpus ledger"
SECTION_D = "### D. Wall-clock ledger"
STALE_IN_CURRENT = (
    "3511.99",
    "3289.81",
    "222.18",
    "33.33",
    "10/10",
    "SOL-003:0",
    "48 -> 3",
    "3 total findings",
)


def _ms(value: float) -> str:
    return f"{float(value):.2f}"


def _mix(counts: dict) -> str:
    return ", ".join(f"{rule}:{counts[rule]}" for rule in sorted(counts))


def _findings(total: int, counts: dict) -> str:
    return f"{total} ({_mix(counts)})"


def _rows(section: str, width: int) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in section.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`") for cell in line.strip().strip("|").split("|")]
        if len(cells) != width or cells[0] in {"Run", ""} or set(cells[0]) <= set("-: "):
            continue
        rows.append(cells)
    return rows


def _split_report(text: str) -> tuple[str, str]:
    current, sep, appendix = text.partition(APPENDIX)
    if not sep:
        raise AssertionError(f"missing {APPENDIX}")
    return current, appendix


class ReportConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = REPORT.read_text(encoding="utf-8")
        cls.current, cls.appendix = _split_report(cls.report)
        cls.results_md = RESULTS_MD.read_text(encoding="utf-8")
        cls.labeled = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
        cls.external = json.loads(EXTERNAL_JSON.read_text(encoding="utf-8"))
        cls.tools = {row["id"]: row for row in cls.external["tools"]}
        cls.rust_log = json.loads((LOGS / "solguard-rust-ast" / "_real_corpus.log").read_text(encoding="utf-8"))
        cls.python_log = json.loads((LOGS / "solguard" / "_real_corpus.log").read_text(encoding="utf-8"))

    def test_solguard_logs_match_their_json_run(self) -> None:
        rust = self.tools["solguard-rust-ast"]["real_corpus"]
        python = self.tools["solguard"]["real_corpus"]
        labeled = self.labeled["real_corpus"]
        self.assertEqual(self.rust_log["elapsed_ms"], rust["elapsed_ms"])
        self.assertEqual(self.rust_log["files_scanned"], rust["files_scanned"])
        self.assertEqual(self.rust_log["total_findings"], rust["total_findings"])
        self.assertEqual(self.rust_log["by_rule"], rust["by_rule"])
        self.assertEqual(sum(self.rust_log["by_rule"].values()), self.rust_log["total_findings"])
        self.assertEqual(self.python_log["elapsed_ms"], python["elapsed_ms"])
        self.assertEqual(self.python_log["files_scanned"], python["files_scanned"])
        self.assertEqual(self.python_log["total_findings"], python["total_findings"])
        self.assertEqual(self.python_log["by_rule"], python["by_rule"])
        self.assertEqual(sum(self.python_log["by_rule"].values()), self.python_log["total_findings"])
        self.assertEqual(labeled["files_scanned"], python["files_scanned"])
        self.assertEqual(labeled["rule_counts"], python["by_rule"])
        self.assertEqual(labeled["total_findings"], python["total_findings"])
        self.assertEqual(sum(labeled["rule_counts"].values()), labeled["total_findings"])
        self.assertIn("SOL-003", labeled["rule_counts"])
        self.assertGreater(labeled["rule_counts"]["SOL-003"], 0)

    def test_other_tool_corpus_logs_match_elapsed(self) -> None:
        for tool_id, tool in self.tools.items():
            if tool_id in {"solguard", "solguard-rust-ast"}:
                continue
            corpus = tool["real_corpus"]
            text = (LOGS / tool_id / "_real_corpus.log").read_text(encoding="utf-8")
            match = re.search(r"^ELAPSED_MS:\s*([0-9]+(?:\.[0-9]+)?)\s*$", text, re.M)
            self.assertIsNotNone(match, tool_id)
            self.assertEqual(_ms(match.group(1)), _ms(corpus["elapsed_ms"]), tool_id)

    def test_current_ledger_matches_logs_and_json(self) -> None:
        self.assertIn("SUPERSEDED", self.current)
        self.assertIn(LEDGER_HEADING, self.current)
        for stale in STALE_IN_CURRENT:
            self.assertNotIn(stale, self.current, stale)
        rust = self.rust_log
        python = self.python_log
        labeled = self.labeled["real_corpus"]
        expected = [
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                "benchmark/external/logs/solguard-rust-ast/_real_corpus.log",
                self.external["generated_at"],
                "solguard-rust-ast",
                str(rust["files_scanned"]),
                "n/a",
                _ms(rust["elapsed_ms"]),
                _findings(rust["total_findings"], rust["by_rule"]),
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                "benchmark/external/logs/solguard/_real_corpus.log",
                self.external["generated_at"],
                "solguard",
                str(python["files_scanned"]),
                "n/a",
                _ms(python["elapsed_ms"]),
                _findings(python["total_findings"], python["by_rule"]),
            ],
            [
                "python-labeled-rerun",
                "benchmark/results.json",
                "n/a",
                self.labeled["generated_at"],
                "python-stdlib",
                str(labeled["files_scanned"]),
                str(labeled["lines_scanned"]),
                _ms(labeled["elapsed_ms"]),
                _findings(labeled["total_findings"], labeled["rule_counts"]),
            ],
        ]
        section = self.current.split(LEDGER_HEADING, 1)[1]
        self.assertEqual(_rows(section, 9), expected)
        self.assertIn(f"{_ms(python['elapsed_ms'] / 1000.0)}s", self.current)
        self.assertIn(f"{round(rust['elapsed_ms'])} ms", self.current)
        self.assertIn(_ms(labeled["elapsed_ms"]), self.current)

    def test_section_d_matches_the_same_runs(self) -> None:
        self.assertIn(SECTION_D, self.results_md)
        section = self.results_md.split(SECTION_D, 1)[1].split("\n## 1.", 1)[0]
        rust = self.tools["solguard-rust-ast"]
        python = self.tools["solguard"]
        labeled_corpus = self.labeled["real_corpus"]
        expected = [
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                self.external["generated_at"],
                "solguard-rust-ast",
                "labeled-92",
                _ms(rust["metrics"]["total_elapsed_ms"]),
                "n/a",
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                self.external["generated_at"],
                "solguard-rust-ast",
                "real-corpus-111",
                _ms(self.rust_log["elapsed_ms"]),
                _findings(self.rust_log["total_findings"], self.rust_log["by_rule"]),
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                self.external["generated_at"],
                "solguard",
                "labeled-92",
                _ms(python["metrics"]["total_elapsed_ms"]),
                "n/a",
            ],
            [
                "external-paired",
                "benchmark/external/external_comparison.json",
                self.external["generated_at"],
                "solguard",
                "real-corpus-111",
                _ms(self.python_log["elapsed_ms"]),
                _findings(self.python_log["total_findings"], self.python_log["by_rule"]),
            ],
            [
                "python-labeled-rerun",
                "benchmark/results.json",
                self.labeled["generated_at"],
                "python-stdlib",
                "labeled-92",
                _ms(self.labeled["elapsed_ms"]),
                "n/a",
            ],
            [
                "python-labeled-rerun",
                "benchmark/results.json",
                self.labeled["generated_at"],
                "python-stdlib",
                "real-corpus-111",
                _ms(labeled_corpus["elapsed_ms"]),
                _findings(labeled_corpus["total_findings"], labeled_corpus["rule_counts"]),
            ],
        ]
        self.assertEqual(_rows(section, 7), expected)

    def test_superseded_snapshot_is_quarantined(self) -> None:
        self.assertIn("SUPERSEDED", self.appendix)
        self.assertIn("3511.99", self.appendix)
        self.assertLess(self.appendix.find("SUPERSEDED"), self.appendix.find("3511.99"))
        self.assertNotIn("3511.99", self.results_md)
        self.assertNotIn("noise at `3` advisories", self.results_md)
        generator = GENERATOR.read_text(encoding="utf-8")
        self.assertNotIn("3511.99", generator)
        self.assertNotIn("noise at `3` advisories", generator)


if __name__ == "__main__":
    unittest.main()
