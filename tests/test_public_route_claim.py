#!/usr/bin/env python3
"""Lock public-route claims to a newer curl --compressed transcript."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
        claim = json.loads(claim_path.read_text(encoding="utf-8"))
        log_path = claim_path.parent / claim["transcript"]
        proc = subprocess.run(
            [sys.executable, str(GATE), "--claim", str(claim_path), "--log", str(log_path)],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertNotIn("outbox/", proc.stdout)
        log = json.loads(log_path.read_text(encoding="utf-8"))
        self.assertIn("curl --compressed", claim["method"])
        self.assertEqual(log["method"], "curl --compressed")
        self.assertIs(log["urllib_sha_authoritative"], False)
        self.assertTrue(log_path.resolve().is_relative_to(claim_path.parent))
        self.assertEqual(claim["utc"], log["measured_at"])
        self.assertTrue(log.get("body_backed"))
        claimed = {row["route"]: row for row in claim["responses"]}
        self.assertCountEqual([r["route"] for r in log["routes"]], ASSETS)
        for logged in log["routes"]:
            row = claimed[logged["route"]]
            self.assertEqual(logged["local_sha256"], row["local_sha256"])
            self.assertEqual(logged["remote_sha256"], row["sha256"])
            self.assertIs(logged["match"], row["matches_local"])
            body = (log_path.parent / logged["body_file"]).read_bytes()
            self.assertEqual(hashlib.sha256(body).hexdigest(), logged["remote_sha256"], logged["route"])
            self.assertEqual(logged["remote_bytes"], len(body), logged["route"])
            self.assertEqual(Path(logged["argv"][0]).name, "curl")
            self.assertIn("--compressed", logged["argv"])
            self.assertNotIn("/tmp/", " ".join(logged["argv"]))
            header = (log_path.parent / logged["header_file"]).read_text(encoding="utf-8", errors="replace")
            self.assertIn(f" {logged['status']}", header)
        evidence = (ROOT / "evidence" / "README.md").read_text(encoding="utf-8")
        brain = (ROOT / "PROJECT_BRAIN.md").read_text(encoding="utf-8")
        self.assertNotIn("The live host still serves `66f88c7edc5c`", evidence)
        self.assertIn("public-routes-curl.json", brain)
        for row in claim["responses"]:
            blob = (ROOT / ASSETS[row["route"]]).read_bytes()
            self.assertEqual(row["local_sha256"], hashlib.sha256(blob).hexdigest(), row["route"])
            self.assertEqual(row["local_bytes"], len(blob), row["route"])
            self.assertEqual(row["matches_local"], row["sha256"] == row["local_sha256"])

    def test_changed_checkout_cannot_reuse_a_prior_capture_timestamp(self) -> None:
        from scripts.public_route_claim_gate import evaluate, stamp_claim
        claim = json.loads((ROOT / "evidence/public-routes.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "curl.json"
            src = ROOT / "evidence" / claim["transcript"]
            data = json.loads(src.read_text())
            for row in data["routes"]:
                for field in ("body_file", "header_file"):
                    dest = root / Path(row[field]).name
                    dest.write_bytes((src.parent / row[field]).read_bytes())
                    row[field] = dest.name
            log.write_text(json.dumps(data))
            previous = root / "previous.json"
            previous.write_bytes(log.read_bytes())
            with self.assertRaisesRegex(ValueError, "overwrite"):
                stamp_claim(ROOT, log, previous, None, None, "")
            self.assertEqual(previous.read_bytes(), log.read_bytes())
            data["routes"][0]["local_sha256"] = "0" * 64
            log.write_text(json.dumps(data))
            path = root / "claim.json"
            claim["transcript"] = log.name
            path.write_text(json.dumps(claim))
            self.assertFalse(evaluate([path], [log])["ok"])
            before = path.read_bytes()
            with self.assertRaises(ValueError):
                stamp_claim(ROOT, log, path, None, None, "")
            self.assertEqual(path.read_bytes(), before)

    def test_arsenal_script_matches_checkout_copy(self) -> None:
        arsenal = os.environ.get("EVO_ARSENAL")
        if not arsenal:
            self.skipTest("EVO_ARSENAL unset")
        other = Path(arsenal) / "skills" / "public-route-claim-gate" / "scripts" / "public_route_claim_gate.py"
        self.assertTrue(other.is_file(), other)
        self.assertEqual(other.read_bytes(), GATE.read_bytes())


if __name__ == "__main__":
    unittest.main()
