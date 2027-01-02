#!/usr/bin/env python3
"""Judge-path links in README.md and evidence/README.md stay resolvable and current."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import unittest

if __package__:
    from .test_deploy import ASSETS
else:  # unittest discover -s tests
    from test_deploy import ASSETS

ROOT = pathlib.Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
EVIDENCE = ROOT / "evidence" / "README.md"
ORIGIN = "https://solguard.dtmino.com"

_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b"
)
_LINK = re.compile(r"\]\(([^)\s]+)\)")
_BANNED = (
    "outbox/",
    "benchmark_sandbox",
    "404",
    "until rollout",
    "after rollout",
    "older version",
)


def _assign(source: str, name: str) -> str:
    match = re.search(rf'^{re.escape(name)} = "([^"]+)"', source, re.M)
    if match is None:
        raise AssertionError(f"missing {name}")
    return match.group(1)


def _targets(text: str) -> list[str]:
    found: list[str] = []
    for target in _LINK.findall(text):
        if target.startswith(("https://", "http://", "mailto:", "#")):
            continue
        found.append(target.split("?", 1)[0])
    return found


class TestReadmeLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.readme = README.read_text(encoding="utf-8")
        cls.evidence = EVIDENCE.read_text(encoding="utf-8")
        cls.head = "\n".join(cls.readme.splitlines()[:70])

    def test_evidence_index_exists_and_is_linked(self) -> None:
        self.assertGreater(EVIDENCE.stat().st_size, 500)
        self.assertIn("](evidence/README.md)", self.head)
        self.assertIn("https://solguard.dtmino.com/pitch", self.head)
        self.assertIn("](vscode-extension/solguard-vscode-2.0.0.vsix?raw=true)", self.head)
        self.assertIn("python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown", self.head)
        self.assertLess(self.head.index("bash verify.sh"), self.head.index("python3 server.py --host 127.0.0.1 --port 8080"))

    def test_judge_links_precede_setup(self) -> None:
        intro = self.head.split("```bash", 1)[0]
        links = _LINK.findall(intro)
        for target in (ORIGIN, ORIGIN + "/pitch", ORIGIN + "/downloads/solguard-vscode-2.0.0.vsix",
                       "#reproduce-the-92-cases-locally"):
            self.assertIn(target, links)
        self.assertLess(links.index("vscode-extension/solguard-vscode-2.0.0.vsix?raw=true"),
                        links.index(ORIGIN + "/downloads/solguard-vscode-2.0.0.vsix"))
        first_block = self.head.split("```bash", 1)[1].split("```", 1)[0]
        self.assertIn("python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown", first_block)
        self.assertNotRegex(first_block, r"\b(?:cargo|pip|playwright|node|venv|verify\.sh)\b")

    def test_hosted_scans_and_gpu_transfer_are_disclosed(self) -> None:
        intro = self.head.split("\n1. ", 1)[0]
        self.assertIn("Live Studio sends code to the server", intro)
        self.assertIn("[Explain](#optional-gpu-triage)", intro)
        self.assertIn("full source file", intro)
        self.assertIn("offline CLI", intro)
        gpu = self.readme.split("### Optional GPU triage", 1)[1].split("For CLI use", 1)[0]
        page = (ROOT / "index.html").read_text(encoding="utf-8")
        for term in ("Explain with server GPU", "full source file", "selected finding",
                     "/api/gpu-triage", "Studio server"):
            self.assertIn(term, page)
            self.assertIn(term, gpu)
        self.assertIn("GPU service", gpu)
        self.assertNotRegex(self.readme, r"(?i)100% private local inference|Explain with Local RTX")

    def test_inspector_has_its_own_entry_point(self) -> None:
        self.assertNotIn("Tab 4 & `/inspector`", self.readme)
        for marker, source, download in (
            ("Tab 4 —", "index.html", "Export full JSON"),
            ("](https://solguard.dtmino.com/inspector)", "inspector.html", "Save JSON"),
        ):
            with self.subTest(source=source):
                page = (ROOT / source).read_text(encoding="utf-8")
                entry = next(line for line in self.readme.splitlines() if marker in line)
                for label in ("Copy for PR", "Copy live link", "Save Markdown", download):
                    self.assertIn(label, entry)
                    self.assertIn(f">{label}</button>", page)

    def test_versions_match_source(self) -> None:
        studio = _assign((ROOT / "server.py").read_text(encoding="utf-8"), "STUDIO_VERSION")
        cli = _assign((ROOT / "solguard_cli.py").read_text(encoding="utf-8"), "TOOL_VERSION")
        package = json.loads((ROOT / "vscode-extension" / "package.json").read_text(encoding="utf-8"))
        extension = package["version"]
        self.assertEqual((studio, cli, extension), ("2.0.1", "2.0.0", "2.0.0"))
        for text in (self.head, self.evidence):
            self.assertIn(f"v{studio}", text)
            self.assertIn(f"v{cli}", text)
            self.assertIn("solguard-vscode-2.0.0.vsix", text)
        self.assertIn("Authority Inspector", self.head)
        archive = ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix"
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        size = f"{archive.stat().st_size:,}"
        self.assertIn(digest, self.readme, "README must cite the on-disk VSIX, not a previous package")
        self.assertIn(digest[:12], self.evidence)
        self.assertIn(size, self.readme)
        self.assertIn("test_inline_attr_and_compact_arith_fix_previews", self.readme)
        self.assertIn("ProgramError::ArithmeticOverflow", self.readme)
        self.assertNotIn("e7fa8d2ab822bf0d", self.readme)
        self.assertNotIn("not the same file", self.readme)
        self.assertNotIn("still fails", self.readme)
        self.assertNotIn("986403c18fb477245e44589b4e9a46a9b2bd1f2213979d77654809067b29205e", self.readme)

    def test_public_route_snapshot_matches_checkout_metadata(self) -> None:
        """Verify the archived comparison separately from the offline candidate."""
        snapshot = json.loads((EVIDENCE.parent / "public-routes.json").read_text(encoding="utf-8"))
        release = json.loads((EVIDENCE.parent / "local-release.json").read_text(encoding="utf-8"))
        self.assertEqual(release["mode"], "offline")
        self.assertIn("](evidence/local-release.json)", self.readme)
        self.assertEqual(snapshot["origin"], ORIGIN)
        self.assertCountEqual([row["route"] for row in snapshot["responses"]], ASSETS.keys())
        same_release = all(row["matches_local"] for row in snapshot["responses"])
        self.assertEqual("matches_local: true" in self.readme, same_release)
        self.assertEqual("matches_local: false" in self.readme, not same_release)
        for row in snapshot["responses"]:
            route = row["route"]
            with self.subTest(route=route):
                self.assertIn(f"]({ORIGIN}{route.rstrip('/')})", self.readme)
                data = (ROOT / ASSETS[route]).read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                asset = release["assets"][route]
                self.assertEqual(asset["path"], ASSETS[route])
                self.assertEqual(asset["local_sha256"], digest)
                self.assertEqual(asset["local_bytes"], len(data))
                self.assertIs(asset["matches_capture"], row["sha256"] == digest)
                self.assertEqual(row["http"], 200)
                self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
                self.assertGreater(row["bytes"], 0)
                self.assertIs(row["matches_local"], row["sha256"] == row["local_sha256"])
                if asset["matches_capture"]:
                    self.assertEqual(row["bytes"], len(data))
                else:
                    self.assertIn(row["sha256"][:12], self.readme, "Document the measured public revision")

    if os.getenv("SOLGUARD_CHECK_DEPLOYED") == "1":
        def test_deployed_assets_match_checkout(self) -> None:
            """Check the live HTML and binary directly, independent of the saved capture."""
            for route, path in ASSETS.items():
                with self.subTest(route=route):
                    response = subprocess.check_output(
                        ["curl", "--disable", "--fail", "--silent", "--show-error", "--compressed",
                         "--write-out", "%{http_code}", "--max-time", "20", ORIGIN + route], timeout=25)
                    body, status = response[:-3], response[-3:]
                    self.assertEqual(status, b"200")
                    self.assertEqual(hashlib.sha256(body).hexdigest(),
                                     hashlib.sha256((ROOT / path).read_bytes()).hexdigest(),
                                     f"Deployed {route} differs from {path}")

    def test_no_stale_internal_paths(self) -> None:
        for label, text in (("README.md", self.readme), ("evidence/README.md", self.evidence)):
            for banned in _BANNED:
                self.assertNotIn(banned, text, f"{label} contains {banned!r}")
            hits = _PRIVATE_IP.findall(text)
            self.assertEqual(hits, [], f"private LAN IPs in {label}: {hits}")

    def test_relative_links_resolve(self) -> None:
        for base, text in ((ROOT, self.readme), (EVIDENCE.parent, self.evidence)):
            headings = re.findall(r"^#{1,6} (.+)$", text, re.M)
            anchors = {"#" + re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
                       for title in headings}
            for target in _LINK.findall(text):
                if target.startswith("#"):
                    self.assertIn(target, anchors, f"missing section {target} in {base}/README.md")
            for target in _targets(text):
                path = (base / target).resolve()
                self.assertTrue(path.is_file() or path.is_dir(), f"missing {target} from {base}")
                self.assertTrue(path.is_relative_to(ROOT), target)


if __name__ == "__main__":
    unittest.main()
