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
        self.assertEqual(rep["total_cases"], 92)
        self.assertEqual(len({(case["suite"], case["case_id"]) for case in rep["cases"]}), 92)
        # Keep the published recall and allow reductions in false positives.
        for name, positives, negatives, max_fp in (
            ("in_scope_idiomatic", 42, 39, 0),
            ("full_sealevel_all", 13, 22, 1),
            ("in_scope_all", 42, 50, 1),
        ):
            with self.subTest(slice=name):
                metrics = rep["slices"][name]
                self.assertEqual(metrics["tp"], positives)
                self.assertEqual(metrics["fn"], 0)
                self.assertEqual(metrics["tn"] + metrics["fp"], negatives)
                self.assertLessEqual(metrics["fp"], max_fp)
                expected = compute_prf(positives, metrics["fp"], 0)
                for key in ("precision", "recall", "f1"):
                    self.assertEqual(metrics[key], expected[key])

        with tempfile.TemporaryDirectory() as td:
            out_json = pathlib.Path(td) / "out.json"
            subprocess.run(
                [sys.executable, str(ROOT / "benchmark" / "run_benchmark.py"), "--dataset", str(cases_dir), "--format", "json", "-o", str(out_json)],
                capture_output=True, text=True, check=True,
            )
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["total_cases"], rep["total_cases"])
            self.assertEqual(parsed["slices"], rep["slices"])
            self.assertEqual(parsed["cases"], rep["cases"])
            print(f"LABELED_BENCHMARK_GATE PASS: {parsed['total_cases']} cases | {parsed['slices']}")


if __name__ == "__main__":
    unittest.main()
