import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import auditor
from benchmark.run_benchmark import compute_prf, evaluate_dataset


class TestSolGuardBenchmark(unittest.TestCase):
    def test_compute_prf_math(self):
        m = compute_prf(tp=8, fp=2, fn=2)
        self.assertAlmostEqual(m["precision"], 0.8)
        self.assertAlmostEqual(m["recall"], 0.8)
        self.assertAlmostEqual(m["f1"], 0.8)
        zero = compute_prf(tp=0, fp=0, fn=0)
        self.assertEqual(zero["precision"], 1.0)
        self.assertEqual(zero["recall"], 1.0)

    def test_non_pub_accounts_fields_detected(self):
        src = """
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct LogMessage<'info> {
    authority: AccountInfo<'info>,
}
"""
        res = auditor.audit_anchor_source(src, "non_pub.rs")
        rules = {f["rule_id"] for f in res["findings"]}
        self.assertIn("SOL-001", rules)
        self.assertIn("SOL-007", rules)

    def test_benchmark_harness_end_to_end(self):
        cases_dir = ROOT / "benchmark" / "cases"
        rep = evaluate_dataset(cases_dir)
        self.assertGreaterEqual(rep["total_cases"], 40)
        s_idio = rep["slices"]["in_scope_idiomatic"]
        self.assertGreaterEqual(s_idio["tp"], 10)
        self.assertGreaterEqual(s_idio["precision"], 0.80)
        self.assertGreaterEqual(s_idio["recall"], 0.70)

        with tempfile.TemporaryDirectory() as td:
            out_json = pathlib.Path(td) / "out.json"
            subprocess.run(
                [sys.executable, str(ROOT / "benchmark" / "run_benchmark.py"), "--dataset", str(cases_dir), "--format", "json", "-o", str(out_json)],
                capture_output=True, text=True, check=True,
            )
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["total_cases"], rep["total_cases"])


if __name__ == "__main__":
    unittest.main()
