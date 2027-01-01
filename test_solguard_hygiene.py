"""Hard gate: demo logs and the workspace stay free of RFC 1918 / CGNAT addresses.

Networks are built from integers. A dotted literal of a private range would
itself fail scan_secret_hygiene(check_private_ips=True).
"""
import ipaddress
import json
import re
import unittest
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DEMO_LOGS = (
    ROOT / "demo_submission" / "inspector-browser.jsonl",
    ROOT / "demo_submission" / "inspector-standalone-browser.jsonl",
)
DOC_NET = ipaddress.ip_network((198 * 2**24 + 51 * 2**16 + 100 * 2**8, 24))
LOOPBACK = ipaddress.ip_network((127 * 2**24, 8))
# 10/8, 172.16/12, 192.168/16, and shared address space 100.64/10.
PRIVATE_NETS = (
    ipaddress.ip_network((10 * 2**24, 8)),
    ipaddress.ip_network((172 * 2**24 + 16 * 2**16, 12)),
    ipaddress.ip_network((192 * 2**24 + 168 * 2**16, 16)),
    ipaddress.ip_network((100 * 2**24 + 64 * 2**16, 10)),
)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".evo-venv", ".venv", "target", "inbox", "outbox"}
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".vsix", ".woff", ".woff2",
    ".pdf", ".zip", ".lock",
}
PUBLIC_HOSTS = {"solguard.dtmino.com"}


def _iter_text_files():
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        data = path.read_bytes()
        if b"\0" in data[:4096]:
            continue
        yield path, data.decode("utf-8", errors="replace")


def _private_hits():
    hits = []
    for path, text in _iter_text_files():
        for match in IPV4_RE.finditer(text):
            ip = ipaddress.ip_address(match.group(0))
            if any(ip in net for net in PRIVATE_NETS):
                line = text.count("\n", 0, match.start()) + 1
                hits.append(f"{path.relative_to(ROOT)}:{line}:{ip}")
    return hits


class TestDemoLogHygiene(unittest.TestCase):
    def test_jsonl_rows_stay_valid_evidence(self):
        for path in DEMO_LOGS:
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(rows), 2, path.name)
            viewports = [tuple(row["viewport"]) for row in rows]
            self.assertEqual(viewports, [(1440, 900), (390, 844)])
            for row in rows:
                self.assertEqual(row["status"], 200)
                self.assertEqual(row["overflow_px"], 0)
                self.assertEqual(row["console_and_page_errors"], [])
                for key in ("url", "group_url"):
                    self.assertIn("/inspector?address=", row[key])

    def test_jsonl_hosts_are_documentation_addresses(self):
        expected = {
            "inspector-browser.jsonl": "198.51.100.99",
            "inspector-standalone-browser.jsonl": "198.51.100.10",
        }
        for path in DEMO_LOGS:
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            for row in rows:
                keys = ["url", "group_url"]
                if "role_address_url" in row:
                    keys.append("role_address_url")
                for key in keys:
                    host = urlparse(row[key]).hostname
                    self.assertEqual(host, expected[path.name], f"{path.name}:{key}")
                    ip = ipaddress.ip_address(host)
                    self.assertTrue(ip in DOC_NET or ip in LOOPBACK or host in PUBLIC_HOSTS)

    def test_workspace_has_no_private_or_cgnat_ipv4(self):
        hits = _private_hits()
        self.assertEqual(hits, [], "private or CGNAT IPv4 leaked:\n" + "\n".join(hits))


if __name__ == "__main__":
    unittest.main()
