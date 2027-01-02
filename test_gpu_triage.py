#!/usr/bin/env python3
"""Tests for SolGuard Studio v2.0 Opt-In Local GPU AI Triage Client + Live RTX 3060 Service."""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import tempfile
from threading import Thread
import unittest

from auditor import SAMPLE_VULNERABLE_VAULT, audit_anchor_source
from gpu_triage import DEFAULT_GPU_TRIAGE_URL, get_triage_health, triage_finding


class TestGpuTriage(unittest.TestCase):
    def test_gpu_service_receives_only_finding_fields_and_nearby_lines(self) -> None:
        """The browser submits a file to Studio. The GPU request has a narrower scope."""
        requests = []

        class Capture(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append((self.path, self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(503)
                self.end_headers()

        source = "\n".join(f"line_{i:03}" for i in range(1, 52))
        finding = {"rule_id": "SOL-003", "line": 26, "snippet": "line_026", "extra": "unrelated_field"}
        with HTTPServer(("127.0.0.1", 0), Capture) as receiver:
            receiver.timeout = 3
            worker = Thread(target=receiver.handle_request)
            worker.start()
            result = triage_finding(finding, source, base_url=f"http://127.0.0.1:{receiver.server_port}", timeout=3)
            worker.join(4)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status_code"], 503)
        self.assertEqual(len(requests), 1)
        path, raw = requests[0]
        self.assertEqual(path, "/triage")
        payload = json.loads(raw)
        self.assertEqual(payload["rule_id"], finding["rule_id"])
        self.assertEqual(payload["source_context"].splitlines(),
                         [f"{i:4d} | line_{i:03}" for i in range(14, 39)])
        self.assertNotIn("source", payload)
        for private in (b"line_013", b"line_039", b"unrelated_field"):
            self.assertNotIn(private, raw)

    def test_browser_proof_requires_a_live_verdict(self) -> None:
        from scripts.verify_studio_v2 import verify_gpu_proof
        from test_ui_playwright import TestSolGuardPlaywrightUI as studio

        studio.setUpClass()
        self.addCleanup(studio.tearDownClass)
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            if os.getenv("REQUIRE_LIVE_GPU_TRIAGE") == "1" or get_triage_health().get("ready"):
                report = verify_gpu_proof(studio.browser, studio.base_url, out)
                self.assertEqual(len(report), 2)
                for result in report:
                    self.assertTrue((out / result["file"]).read_bytes().startswith(b"\x89PNG"))
            else:
                with self.assertRaisesRegex(RuntimeError, "GPU triage offline"):
                    verify_gpu_proof(studio.browser, studio.base_url, out)
                self.assertEqual(list(out.iterdir()), [], "Offline UI cannot produce GPU proof")

    def test_offline_endpoint_graceful_fallback(self) -> None:
        health = get_triage_health("http://127.0.0.1:19", timeout=1.0)
        self.assertFalse(health["ready"])
        self.assertFalse(health["reachable"])
        self.assertTrue(health["deterministic_engine_untouched"])
        self.assertEqual(health["cost_usd"], 0.0)

        res = triage_finding(
            {"rule_id": "SOL-001", "severity": "CRITICAL", "title": "Missing Signer", "line": 10},
            base_url="http://127.0.0.1:19",
            timeout=1.0,
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res["deterministic_engine_untouched"])

    def test_live_rtx3060_triage_if_ready(self) -> None:
        health = get_triage_health(DEFAULT_GPU_TRIAGE_URL, timeout=4.0)
        if not health.get("ready"):
            if os.environ.get("REQUIRE_LIVE_GPU_TRIAGE") == "1":
                self.fail("Live GPU triage not ready. Check the local service and its /health endpoint.")
            self.skipTest(f"Local GPU triage service not ready: {health.get('status')}")

        self.assertEqual(health["cost_usd"], 0.0)
        self.assertTrue(health["deterministic_engine_untouched"])
        self.assertIn("RTX 3060", health["gpu"]["gpu_name"])

        report = audit_anchor_source(SAMPLE_VULNERABLE_VAULT, "vault.rs")
        sol001 = next(f for f in report["findings"] if f["rule_id"] == "SOL-001")
        res = triage_finding(sol001, source=SAMPLE_VULNERABLE_VAULT, base_url=DEFAULT_GPU_TRIAGE_URL, timeout=60.0)
        self.assertTrue(res["ok"], f"GPU triage failed: {res}")
        self.assertEqual(res["cost_usd"], 0.0)
        self.assertTrue(res["deterministic_engine_untouched"])
        self.assertIn(res["triage_verdict"], {"TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"})
        self.assertGreater(res["latency_ms"], 0.0)
        self.assertGreaterEqual(len(res["exploit_path_steps"]), 1)
        self.assertTrue(res["recommended_rust_fix"])


if __name__ == "__main__":
    unittest.main()
