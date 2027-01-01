#!/usr/bin/env python3
"""Lock the Demo Day 30-second judge path at the top of README.md."""
from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent
README = ROOT / "README.md"

# RFC 1918, loopback-as-LAN documentation mistakes, and CGNAT. 127.0.0.1 is allowed.
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b"
)

_REQUIRED_IN_HEAD = (
    "30-second judge path",
    "https://solguard.dtmino.com",
    "](demo_submission/PITCH.md)",
    "GET /pitch",
    "inspector_server.py",
    "demo_submission/DEMO_DAY_DECK.html",
    "demo_submission/REAL_WORLD_AUDIT_REPORT.md",
    "solguard-vscode-2.0.0.vsix",
    "python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown",
    "optional private corpus is skipped when absent",
    "bash verify.sh",
    "python3 server.py --host 127.0.0.1 --port 8080",
    "100% F1",
    "96.3% F1",
    "37.9×",
    "13 rules",
)


class TestReadmeJudgePath(unittest.TestCase):
    def test_thirty_second_path_stays_at_top(self) -> None:
        text = README.read_text(encoding="utf-8")
        head = "\n".join(text.splitlines()[:70])
        for needle in _REQUIRED_IN_HEAD:
            self.assertIn(needle, head, f"missing from README head: {needle}")
        self.assertLess(
            head.index("30-second judge path"),
            head.index("## Install-Free Quickstart"),
            "judge path must sit above the install quickstart",
        )
        self.assertLess(
            head.index("bash verify.sh"),
            head.index("python3 server.py --host 127.0.0.1 --port 8080"),
            "verify.sh must run before the foreground server in the judge block",
        )
        self.assertNotIn("404", head, "judge path must not advertise a dead public /pitch URL")
        self.assertNotIn("pending", head.lower(), "judge path must link the in-repo deck, not a pending deploy")
        self.assertIn("](https://solguard.dtmino.com/pitch)", head)

    def test_judge_can_follow_the_offline_path(self) -> None:
        head = README.read_text().split("## Install-Free Quickstart")[0]
        self.assertIn("98.8% F1", head)
        self.assertIn("overlap", head)
        self.assertIn("](evidence/README.md)", head)
        self.assertIn("](vscode-extension/solguard-vscode-2.0.0.vsix?raw=true)", head)
        for target in re.findall(r"\]\(([^)]+)\)", head):
            if target.startswith(("https://", "http://", "#")):
                continue
            self.assertTrue((ROOT / target.split("?")[0]).is_file(), target)

    def test_readme_has_no_private_lan_ip(self) -> None:
        text = README.read_text(encoding="utf-8")
        hits = _PRIVATE_IP.findall(text)
        self.assertEqual(hits, [], f"private LAN IPs in README.md: {hits}")
        self.assertNotIn("../demo_submission/", text, "README links must stay relative to the repo root")


if __name__ == "__main__":
    unittest.main()
