#!/usr/bin/env python3
"""Verification tests for the real external tool head-to-head benchmark suite."""
from __future__ import annotations

import json
import pathlib
import sys
import unittest

EXT_DIR = pathlib.Path(__file__).resolve().parent
if str(EXT_DIR) not in sys.path:
    sys.path.insert(0, str(EXT_DIR))

import run_external_benchmark as ext_bench


class TestExternalBenchmark(unittest.TestCase):
    def test_compute_prf_math(self) -> None:
        m = ext_bench.compute_prf(tp=8, fp=2, fn=2)
        self.assertAlmostEqual(m["precision"], 0.8)
        self.assertAlmostEqual(m["recall"], 0.8)
        self.assertAlmostEqual(m["f1"], 0.8)
        z = ext_bench.compute_prf(tp=0, fp=0, fn=5)
        self.assertEqual(z["precision"], 0.0)
        self.assertEqual(z["recall"], 0.0)
        self.assertEqual(z["f1"], 0.0)

    def test_external_comparison_artifacts_exist_and_non_pending(self) -> None:
        json_path = EXT_DIR / "external_comparison.json"
        md_path = EXT_DIR / "EXTERNAL_COMPARISON.md"
        self.assertTrue(json_path.is_file(), f"Missing {json_path}")
        self.assertTrue(md_path.is_file(), f"Missing {md_path}")

        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(data["total_cases"], 60)
        tools = {t["id"]: t for t in data["tools"]}

        # Must include SolGuard + at least 5 real external executed tools (incl. Anchor Sentinel)
        self.assertIn("solguard", tools)
        executed_external = [
            tid for tid, t in tools.items()
            if tid not in ("solguard", "solguard-rust-ast") and t["metrics"]["ok_cases"] >= 60
        ]
        self.assertGreaterEqual(
            len(executed_external),
            5,
            f"Expected >= 5 real external tools executed on >= 60 cases, got {executed_external}",
        )

        # Verify raw execution logs exist for each executed tool AND _real_corpus.log for all 8 tools
        logs_root = EXT_DIR / "logs"
        for tid in executed_external:
            tlog = logs_root / tid
            self.assertTrue(tlog.is_dir(), f"Missing logs dir for {tid}")
            log_files = list(tlog.glob("*.log"))
            self.assertGreaterEqual(len(log_files), 60, f"Expected >= 60 raw logs for {tid}")
        for tid in tools:
            rc_log = logs_root / tid / "_real_corpus.log"
            self.assertTrue(rc_log.is_file(), f"Missing _real_corpus.log for {tid}")
        radar_rc = tools.get("auditware-radar", {}).get("real_corpus", {})
        self.assertTrue(radar_rc.get("ok"), f"Expected auditware-radar real_corpus ok=True, got {radar_rc}")
        self.assertGreater(radar_rc.get("total_findings", 0), 0)
        if "solguard-rust-ast" in tools and tools["solguard-rust-ast"]["metrics"]["ok_cases"] >= 60:
            rlog = logs_root / "solguard-rust-ast"
            self.assertTrue(rlog.is_dir(), "Missing logs dir for solguard-rust-ast")
            self.assertGreaterEqual(len(list(rlog.glob("*.json"))), 60)

        # Verify zero 'Pending' placeholders in markdown report
        md_text = md_path.read_text(encoding="utf-8")
        self.assertNotIn("Pending", md_text)
        self.assertIn("Sec3 X-Ray", md_text)
        self.assertIn("Auditware Radar", md_text)
        self.assertIn("Solana Fender", md_text)
        self.assertIn("Anchor Sentinel", md_text)

    def test_source_derived_idl_marks_signer_only_from_source(self) -> None:
        secure = """
        pub fn log_message(ctx: Context<LogMessage>) -> ProgramResult { Ok(()) }
        #[derive(Accounts)]
        pub struct LogMessage<'info> {
            authority: Signer<'info>,
            vault: AccountInfo<'info>,
        }
        """
        idl = ext_bench.synthesize_anchor_idl(secure, "demo")
        self.assertEqual(idl["version"], "0.30.0")
        self.assertNotIn("metadata", idl)
        accts = {a["name"]: a for a in idl["instructions"][0]["accounts"]}
        self.assertTrue(accts["authority"]["signer"])
        self.assertFalse(accts["vault"]["signer"])

        insecure = secure.replace("Signer<'info>", "AccountInfo<'info>")
        idl_bad = ext_bench.synthesize_anchor_idl(insecure, "demo")
        accts_bad = {a["name"]: a for a in idl_bad["instructions"][0]["accounts"]}
        self.assertFalse(accts_bad["authority"]["signer"])


if __name__ == "__main__":
    unittest.main()
