#!/usr/bin/env python3
"""Lock public-route claims to a newer curl --compressed transcript."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "public_route_claim_gate.py"
ASSETS = {
    "/": "index.html",
    "/inspector": "inspector.html",
    "/pitch": "demo_submission/DEMO_DAY_DECK.html",
    "/downloads/solguard-vscode-2.0.0.vsix": "vscode-extension/solguard-vscode-2.0.0.vsix",
}


class TestPublicRouteClaim(unittest.TestCase):
    def test_self_test_covers_false_claim_order_and_urllib(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(GATE), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("SELF_TEST_OK", proc.stdout)
        self.assertIn('"self_test": true', proc.stdout)

    def test_checkout_claim_matches_files_and_curl_log(self) -> None:
        claim_path = ROOT / "evidence" / "public-routes.json"
        log_path = ROOT / "evidence" / "public-routes-curl.json"
        proc = subprocess.run(
            [sys.executable, str(GATE), "--claim", str(claim_path), "--log", str(log_path)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertNotIn("outbox/", proc.stdout)
        claim = json.loads(claim_path.read_text(encoding="utf-8"))
        log = json.loads(log_path.read_text(encoding="utf-8"))
        self.assertIn("curl --compressed", claim["method"])
        self.assertEqual(log["method"], "curl --compressed")
        self.assertIs(log["urllib_sha_authoritative"], False)
        self.assertEqual(claim["transcript"], log_path.name)
        self.assertEqual(claim["utc"], log["measured_at"])
        for row in claim["responses"]:
            blob = (ROOT / ASSETS[row["route"]]).read_bytes()
            self.assertEqual(row["local_sha256"], hashlib.sha256(blob).hexdigest(), row["route"])
            self.assertEqual(row["local_bytes"], len(blob), row["route"])
            self.assertEqual(row["matches_local"], row["sha256"] == row["local_sha256"])

    def test_arsenal_script_matches_checkout_copy(self) -> None:
        arsenal = os.environ.get("EVO_ARSENAL")
        if not arsenal:
            self.skipTest("EVO_ARSENAL unset")
        other = Path(arsenal) / "skills" / "public-route-claim-gate" / "scripts" / "public_route_claim_gate.py"
        self.assertTrue(other.is_file(), other)
        self.assertEqual(other.read_bytes(), GATE.read_bytes())


if __name__ == "__main__":
    unittest.main()
