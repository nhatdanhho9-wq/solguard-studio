#!/usr/bin/env python3
"""Subprocess CLI and SARIF 2.1.0 integration tests for solguard_cli.py."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT
from test_solguard import CPI_SIGNER_SRC, PDA_COLLISION_SRC, TOKEN2022_SRC

ROOT = pathlib.Path(__file__).resolve().parent
CLI_PATH = ROOT / "solguard_cli.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "solguard-audit.yml"

MEDIUM_ONLY_SRC = r"""use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct ReadOnly<'info> {
    pub oracle_feed: UncheckedAccount<'info>,
}
"""


def _run_cli(*args: str, cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI_PATH), *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=20,
    )


class TestSolGuardCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = pathlib.Path(tempfile.mkdtemp(prefix="solguard_cli_test_"))

        # Multi-file vulnerable Anchor workspace covering SOL-001..SOL-010
        self.vuln_dir = self.tmpdir / "vuln_project"
        vuln_src = self.vuln_dir / "programs" / "vault" / "src"
        vuln_src.mkdir(parents=True)
        (vuln_src / "lib.rs").write_text(
            SAMPLE_VULNERABLE_VAULT
            + '\npub fn bad_pda() { let _ = Pubkey::create_program_address(&[b"s", &[bump]], pid).unwrap(); }\n',
            encoding="utf-8",
        )
        (vuln_src / "token2022.rs").write_text(TOKEN2022_SRC, encoding="utf-8")
        (vuln_src / "cpi_pda.rs").write_text(CPI_SIGNER_SRC + "\n" + PDA_COLLISION_SRC, encoding="utf-8")

        # Multi-file hardened Anchor workspace (0 findings, 100/100)
        self.secure_dir = self.tmpdir / "secure_project"
        sec_src = self.secure_dir / "programs" / "vault" / "src"
        sec_src.mkdir(parents=True)
        head, tail = SAMPLE_SECURE_VAULT.split("#[derive(Accounts)]", 1)
        (sec_src / "lib.rs").write_text(head, encoding="utf-8")
        (sec_src / "accounts.rs").write_text("#[derive(Accounts)]" + tail, encoding="utf-8")

        # Medium-only single file (SOL-007 only)
        self.medium_file = self.tmpdir / "medium_only.rs"
        self.medium_file.write_text(MEDIUM_ONLY_SRC, encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_cli_is_executable_and_rules_subcommand(self) -> None:
        self.assertTrue(os.access(CLI_PATH, os.X_OK), "solguard_cli.py must be executable")
        res_text = _run_cli("rules")
        self.assertEqual(res_text.returncode, 0, res_text.stderr)
        for i in range(1, 14):
            self.assertIn(f"SOL-{i:03d}", res_text.stdout)

        res_json = _run_cli("rules", "--format", "json")
        self.assertEqual(res_json.returncode, 0, res_json.stderr)
        payload = json.loads(res_json.stdout)
        ids = [r["id"] for r in payload["rules"]]
        self.assertEqual(ids, [f"SOL-{i:03d}" for i in range(1, 14)])

    def test_scan_vulnerable_multifile_dir_text_json_sarif(self) -> None:
        # text
        r_text = _run_cli("scan", str(self.vuln_dir), "--format", "text")
        self.assertEqual(r_text.returncode, 0, r_text.stderr)
        self.assertIn("Security Score: 0/100 (Grade F)", r_text.stdout)
        self.assertIn("SOL-001", r_text.stdout)
        self.assertIn("SOL-008", r_text.stdout)

        # json
        r_json = _run_cli("scan", str(self.vuln_dir), "--format", "json")
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        j = json.loads(r_json.stdout)
        self.assertEqual(len(j["files_scanned"]), 3)
        self.assertEqual(j["security_score"], 0)
        self.assertEqual({f["rule_id"] for f in j["findings"]}, {f"SOL-{i:03d}" for i in range(1, 11)})

        # sarif 2.1.0
        r_sarif = _run_cli("scan", str(self.vuln_dir), "--format", "sarif")
        self.assertEqual(r_sarif.returncode, 0, r_sarif.stderr)
        sarif = json.loads(r_sarif.stdout)
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)

        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "SolGuard")
        self.assertEqual([r["id"] for r in driver["rules"]], [f"SOL-{i:03d}" for i in range(1, 14)])

        results = run["results"]
        self.assertEqual(len(results), j["total_findings"])
        self.assertGreaterEqual(len(results), 10)
        for item in results:
            self.assertRegex(item["ruleId"], r"^SOL-0(?:0[1-9]|1[0-3])$")
            self.assertIn(item["level"], ("error", "warning", "note"))
            self.assertTrue(item["message"]["text"])
            phys = item["locations"][0]["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]
            self.assertTrue(uri.endswith(".rs"), f"Unexpected URI: {uri}")
            self.assertNotIn("\\", uri)
            self.assertIsInstance(phys["region"]["startLine"], int)
            self.assertGreaterEqual(phys["region"]["startLine"], 1)

    def test_scan_hardened_multifile_dir_scores_100_and_empty_sarif(self) -> None:
        r_json = _run_cli("scan", str(self.secure_dir), "--format", "json", "--fail-on", "medium")
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        j = json.loads(r_json.stdout)
        self.assertEqual(len(j["files_scanned"]), 2)
        self.assertEqual(j["total_findings"], 0)
        self.assertEqual(j["security_score"], 100)
        self.assertEqual(j["grade"], "A+")

        r_sarif = _run_cli("scan", str(self.secure_dir), "--format", "sarif", "--fail-on", "medium")
        self.assertEqual(r_sarif.returncode, 0, r_sarif.stderr)
        sarif = json.loads(r_sarif.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 13)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_fail_on_exit_codes_across_thresholds(self) -> None:
        # Vulnerable project has CRITICAL, HIGH, MEDIUM
        self.assertEqual(_run_cli("scan", str(self.vuln_dir), "--fail-on", "critical").returncode, 1)
        self.assertEqual(_run_cli("scan", str(self.vuln_dir), "--fail-on", "high").returncode, 1)
        self.assertEqual(_run_cli("scan", str(self.vuln_dir), "--fail-on", "medium").returncode, 1)
        self.assertEqual(_run_cli("scan", str(self.vuln_dir), "--fail-on", "none").returncode, 0)

        # Medium-only file only trips --fail-on medium
        self.assertEqual(_run_cli("scan", str(self.medium_file), "--fail-on", "critical").returncode, 0)
        self.assertEqual(_run_cli("scan", str(self.medium_file), "--fail-on", "high").returncode, 0)
        self.assertEqual(_run_cli("scan", str(self.medium_file), "--fail-on", "medium").returncode, 1)
        self.assertEqual(_run_cli("scan", str(self.medium_file), "--fail-on", "none").returncode, 0)

    def test_scan_single_file_and_output_file_flag(self) -> None:
        out_sarif = self.tmpdir / "reports" / "out.sarif"
        res = _run_cli(
            "scan",
            "programs",
            "--format",
            "sarif",
            "--fail-on",
            "high",
            "--output",
            str(out_sarif),
            cwd=self.vuln_dir,
        )
        self.assertEqual(res.returncode, 1, res.stderr)
        self.assertTrue(out_sarif.is_file())
        sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]}
        self.assertTrue(all(u.startswith("programs/") for u in uris), f"Expected repo-relative URIs, got: {uris}")

    def test_scan_missing_path_exits_nonzero(self) -> None:
        res = _run_cli("scan", str(self.tmpdir / "does_not_exist"))
        self.assertEqual(res.returncode, 2)
        self.assertIn("does not exist", res.stderr)

    def test_github_workflow_and_packaging_files(self) -> None:
        wf = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("pull_request:", wf)
        self.assertIn("workflow_call:", wf)
        self.assertIn("solguard_cli.py scan", wf)
        self.assertIn("--format sarif", wf)
        self.assertIn("upload-sarif@v3", wf)
        self.assertIn("programs", wf)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for i in range(1, 11):
            self.assertIn(f"SOL-{i:03d}", readme)
        self.assertIn("solguard_cli.py", readme)
        self.assertIn("server.py", readme)
        self.assertIn("MIT License", (ROOT / "LICENSE").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
