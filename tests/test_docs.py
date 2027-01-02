#!/usr/bin/env python3
"""Lock README version, verify.sh prerequisites, and verified VSIX behavior."""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
README_PATH = ROOT / "README.md"

_HEAD_TOKENS = (
    "Python 3.11+",
    "Git",
    "Node.js",
    "Rust with Cargo",
    "Playwright",
    "google-chrome",
    "Chromium",
    "optional private corpus is skipped when absent",
    "bash verify.sh",
    "STUDIO_VERSION",
    "TOOL_VERSION",
    "v2.0.1",
    "v2.0.0",
    "solguard-vscode-2.0.0.vsix",
    "The Inspector header links to Live Studio and the Pitch Deck.",
    "GET /pitch",
)

_VSIX_TOKENS = (
    "solguard.cliDir",
    "The VSIX bundles",
    "rust_engine_bridge.py",
    "patch_suggester.py",
    "scans a Rust file on open and on save",
    "SolGuard: Audit Active Anchor File",
    "evidence/vscode-installed-1440x900.png",
    "Problems",
    "node vscode-extension/test/extension.test.js",
    "SOL-001",
    "SOL-003",
    "SOL-011",
    "SOL-013",
    "auditDocument",
    "anchor_lang::prelude::ProgramError::ArithmeticOverflow",
)

# Judge-facing overclaims from council #B2 and #B3. Keep these out of README.md.
_BANNED = (
    "while developers edit",
    "before saving",
    "the editor may show ready until the first save",
    "links to the public studio and extension download",
    "real-time",
    "realtime",
    "as you type",
    "every keystroke",
    "does not bundle",
    "separate from the vsix",
)


def _assign(source: str, name: str) -> str:
    match = re.search(rf'^{re.escape(name)} = "([^"]+)"', source, re.M)
    if match is None:
        raise AssertionError(f"missing {name}")
    return match.group(1)


class TestDocsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.readme = README_PATH.read_text(encoding="utf-8")
        cls.head = "\n".join(cls.readme.splitlines()[:70])
        cls.server = (ROOT / "server.py").read_text(encoding="utf-8")
        cls.cli = (ROOT / "solguard_cli.py").read_text(encoding="utf-8")
        cls.extension = (ROOT / "vscode-extension" / "src" / "extension.ts").read_text(encoding="utf-8")
        cls.package = json.loads((ROOT / "vscode-extension" / "package.json").read_text(encoding="utf-8"))

    def test_version_matrix_matches_source(self) -> None:
        studio = _assign(self.server, "STUDIO_VERSION")
        cli = _assign(self.cli, "TOOL_VERSION")
        extension = self.package["version"]
        self.assertEqual(studio, "2.0.1")
        self.assertEqual(cli, "2.0.0")
        self.assertEqual(extension, "2.0.0")
        self.assertIn(f"**v{studio}** (`STUDIO_VERSION`", self.head)
        self.assertIn(f"**v{cli}** (`TOOL_VERSION`", self.head)
        self.assertIn(f"package is **v{extension}**", self.head)
        self.assertIn("solguard-vscode-2.0.0.vsix", self.head)

    def test_verify_prerequisites_in_judge_head(self) -> None:
        for token in _HEAD_TOKENS:
            self.assertIn(token, self.head, token)
        self.assertLess(
            self.head.index("bash verify.sh"),
            self.head.index("python3 server.py --host 127.0.0.1 --port 8080"),
        )
        self.assertNotIn("404", self.head)
        self.assertNotIn("pending", self.head.lower())

    def test_first_scan_needs_only_python(self) -> None:
        quickstart = self.readme.split("## Install-Free Quickstart", 1)[1]
        commands = quickstart.split("```bash\n", 1)[1].split("```", 1)[0].splitlines()
        sample = "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure"
        args = ["solguard_cli.py", "scan", sample, "--fix-preview"]
        self.assertEqual(commands, ["python3 " + " ".join(args)])
        scan = subprocess.run([sys.executable, "-S", *args], cwd=ROOT, check=True,
                              capture_output=True, text=True, timeout=15)
        self.assertIn("Findings: 1 (", scan.stdout)
        for expected in ("SOL-003", "src/lib.rs:6", "checked_sub"):
            self.assertIn(expected, scan.stdout)
            self.assertIn(expected, quickstart.split("###", 1)[0])

    def test_benchmark_table_matches_saved_run(self) -> None:
        data = json.loads((ROOT / "benchmark/external/external_comparison.json").read_text())
        table = self.readme.split("## Measured Head-to-Head Benchmark", 1)[1].split("\n## ", 1)[0]
        self.assertIn("separate private corpus", table)
        header, _, *rows = [
            [cell.strip().strip("*").replace("`", "") for cell in line.strip("|").split("|")]
            for line in table.splitlines() if line.startswith("|")
        ]
        self.assertEqual(len(rows), len(data["tools"]))
        labels = {"solguard-rust-ast": "SolGuard Rust", "solguard": "SolGuard Python"}
        slices = {"Idiomatic F1 (81)": "in_scope_idiomatic", "Sealevel F1 (35)": "sealevel_attacks_all",
                  "F1 (92)": "all_cases_incl_manual_secure"}
        for tool in data["tools"]:
            with self.subTest(tool=tool["id"]):
                label = labels.get(tool["id"], tool["name"])
                cells = next(row for row in rows if row[0].startswith(label))
                row = dict(zip(header, cells, strict=True))
                metrics, corpus = tool["metrics"], tool["real_corpus"]
                self.assertEqual(row["Runnable"], f"{metrics['ok_cases']}/92")
                for column, key in slices.items():
                    f1 = metrics["slices"][key]["f1"]
                    self.assertEqual(row[column], "Blocked" if f1 is None else f"{f1:.1%}")
                noise = "Blocked"
                if corpus["ok"]:
                    ms = corpus["elapsed_ms"]
                    elapsed = f"{ms:.0f} ms" if ms < 1000 else f"{ms / 1000:.2f} s"
                    note = "*" if tool["id"] == "anchor-sentinel" else ""
                    noise = f"{corpus['total_findings']}{note} ({elapsed})"
                self.assertEqual(row["111-File Corpus Noise"], noise)
                for column, key in (("92-Case Total", "total_elapsed_ms"), ("Median/Case", "median_case_ms")):
                    expected = f"{metrics[key]:,.2f} ms" if metrics["ok_cases"] else "Blocked"
                    self.assertEqual(row[column], expected)

    def test_vsix_behavior_matches_extension_source(self) -> None:
        self.assertIn("onDidOpenTextDocument", self.extension)
        self.assertIn("onDidSaveTextDocument", self.extension)
        self.assertNotIn("onDidChangeTextDocument", self.extension)
        self.assertIn('statusBar.text = "$(shield) SolGuard: Ready"', self.extension)
        self.assertIn("doc.isDirty ? doc.getText()", self.extension)
        settings = self.package["contributes"]["configuration"]["properties"]
        self.assertIn("on open and save", settings["solguard.auditOnSave"]["description"])
        self.assertEqual(settings["solguard.engine"]["default"], "auto")
        self.assertEqual(settings["solguard.cliDir"]["default"], "")
        self.assertIn("`solguard.engine` at `auto`", self.readme)
        archive = f"vscode-extension/solguard-vscode-{self.package['version']}.vsix"
        self.assertIn(f"code --install-extension {archive}", self.readme)
        with zipfile.ZipFile(ROOT / archive) as vsix:
            packaged = json.loads(vsix.read("extension/package.json"))["contributes"]
        self.assertEqual(packaged["configuration"]["properties"], settings)
        self.assertEqual(settings["solguard.rustBin"]["default"], "")
        self.assertIn("solguard.rustBin", self.readme)
        select = next(c for c in packaged["commands"] if c["command"] == "solguard.selectEngine")
        self.assertIn(select["title"], self.readme)
        for token in _VSIX_TOKENS:
            self.assertIn(token, self.readme, token)
        lowered = self.readme.lower()
        for banned in _BANNED:
            self.assertNotIn(banned, lowered, banned)

    def test_public_links_do_not_cite_stale_host_notes(self) -> None:
        self.assertNotIn("outbox/", self.readme)
        self.assertNotIn("benchmark_sandbox", self.readme)
        self.assertNotIn("404", self.readme)
        self.assertNotIn("pending", self.readme.lower())
        self.assertNotIn("until rollout", self.readme.lower())
        self.assertIn("https://solguard.dtmino.com/pitch", self.readme)
        self.assertIn(
            "https://solguard.dtmino.com/downloads/solguard-vscode-2.0.0.vsix",
            self.readme,
        )
        import hashlib
        vsix_digest = hashlib.sha256((ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix").read_bytes()).hexdigest()
        self.assertIn(vsix_digest[:12], self.readme)
        self.assertIn("](evidence/README.md)", self.readme)
        self.assertTrue((ROOT / "evidence" / "README.md").is_file())

    def test_sol003_problems_text_matches_compilable_quick_fix(self) -> None:
        sys.path.insert(0, str(ROOT))
        from auditor import SAMPLE_VULNERABLE_VAULT, audit_anchor_source

        report = audit_anchor_source(SAMPLE_VULNERABLE_VAULT, "vulnerable_vault.rs")
        sol003 = [item for item in report["findings"] if item["rule_id"] == "SOL-003"]
        self.assertGreaterEqual(len(sol003), 1)
        prelude = "anchor_lang::prelude::ProgramError::ArithmeticOverflow"
        for item in sol003:
            self.assertIn(prelude, item["fix"])
            self.assertNotIn("ErrorCode::", item["fix"])
        analyzer = (ROOT / "rust_engine" / "src" / "analyzer.rs").read_text(encoding="utf-8")
        self.assertIn(prelude, analyzer)
        self.assertNotIn("ErrorCode::InsufficientBalance", analyzer)
        self.assertNotIn("ErrorCode::MathOverflow", analyzer)
        vsix = ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix"
        with zipfile.ZipFile(vsix) as archive:
            bundled = archive.read("extension/auditor.py").decode("utf-8")
        self.assertIn(prelude, bundled)
        self.assertNotIn("ErrorCode::InsufficientBalance", bundled)
        self.assertNotIn("ErrorCode::MathOverflow", bundled)


if __name__ == "__main__":
    unittest.main()
