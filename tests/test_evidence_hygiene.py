"""Hard gate: zero orphan or stale PNGs across evidence/ and screenshots/.

Every PNG in evidence/ and screenshots/ must belong to one of the SHA-256
manifests (viewport-report.json, browser-actions.json, vscode-quick-fix.json)
or be a byte-identical pitch-slide alias of its canonical evidence/pitch-*.png.
"""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SLIDES = ("overview", "problem", "benchmark", "protocols", "dx", "market", "founder")
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"IEND\xaeB`\x82"
VALID_VERDICTS = {"TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"}
RETIRED_VSIX_PREFIXES = (
    "5aac1e9f43af",
    "986403c18fb4",
    "e7fa8d2ab822",
)


def _canonical_pitch_name(filename: str) -> str | None:
    if not filename.startswith("pitch-") or not filename.endswith(".png"):
        return None
    name = filename.replace("pitch-desktop-", "pitch-").replace("pitch-mobile-", "pitch-")
    name = name.replace("pitch-all-slides-", "pitch-all-")
    if name in ("pitch-1440x900.png", "pitch-390x844.png"):
        name = name.replace("pitch-", "pitch-overview-")
    for idx, title in enumerate(SLIDES, 1):
        name = name.replace(f"pitch-slide-{idx}-", f"pitch-{title}-")
    return name


def audit_evidence_tree(root: Path = ROOT) -> dict[str, list[str]]:
    """Inspect evidence/ and screenshots/ for orphans, stale aliases, or hash drift."""
    evidence_dir = root / "evidence"
    screenshots_dir = root / "screenshots"

    viewport = json.loads((evidence_dir / "viewport-report.json").read_text(encoding="utf-8"))
    actions = json.loads((evidence_dir / "browser-actions.json").read_text(encoding="utf-8"))
    vscode = json.loads((evidence_dir / "vscode-quick-fix.json").read_text(encoding="utf-8"))

    tracked_evidence: set[str] = set()
    tracked_screenshots: set[str] = set()
    source_drift: list[str] = []

    expected_deck = sha256((root / "demo_submission/DEMO_DAY_DECK.html").read_bytes()).hexdigest()
    if viewport.get("deck_sha256") != expected_deck:
        source_drift.append("viewport-report.json deck_sha256 mismatch")

    for manifest_name, manifest in (
        ("viewport-report.json", viewport),
        ("browser-actions.json", actions),
    ):
        for rel_src, recorded in manifest.get("source_sha256", {}).items():
            actual = sha256((root / rel_src).read_bytes()).hexdigest()
            if actual != recorded:
                source_drift.append(f"{manifest_name} source_sha256[{rel_src}] mismatch")

    for row in viewport.get("captures", []):
        tracked_evidence.add(row["file"])

    for row in actions.get("actions", []):
        for ref in (row["file"], *row.get("aliases", [])):
            resolved = (evidence_dir / ref).resolve()
            rel = resolved.relative_to(root.resolve())
            if rel.parts[0] == "evidence":
                tracked_evidence.add(rel.name)
            elif rel.parts[0] == "screenshots":
                tracked_screenshots.add(rel.name)

    for section in (
        vscode.get("screenshots", {}),
        vscode.get("preview_diff", {}).get("screenshots", {}),
        vscode.get("gpu_triage", {}).get("screenshots", {}),
        vscode.get("close_vault", {}).get("screenshots", {}),
    ):
        for name in section:
            tracked_evidence.add(name)

    gpu_proof_path = evidence_dir / "studio-gpu-proof.json"
    gpu_proof_errors: list[str] = []
    if gpu_proof_path.is_file():
        gpu_proof = json.loads(gpu_proof_path.read_text(encoding="utf-8"))
        if gpu_proof.get("ready") is not True:
            gpu_proof_errors.append("studio-gpu-proof.json ready != True")
        seen_hashes: dict[str, str] = {}
        captures = gpu_proof.get("captures", [])
        if len(captures) < 2:
            gpu_proof_errors.append("studio-gpu-proof.json needs desktop and mobile captures")
        for cap in captures:
            fname = cap.get("file", "")
            tracked_evidence.add(fname)
            fpath = evidence_dir / fname
            if not fpath.is_file():
                gpu_proof_errors.append(f"missing {fname}")
                continue
            raw = fpath.read_bytes()
            digest = sha256(raw).hexdigest()
            if digest != cap.get("sha256"):
                gpu_proof_errors.append(f"sha256 mismatch for {fname}")
            if cap.get("verdict") not in VALID_VERDICTS:
                gpu_proof_errors.append(f"invalid verdict in {fname}: {cap.get('verdict')}")
            if cap.get("overflow_px") != 0 or cap.get("errors"):
                gpu_proof_errors.append(f"layout/console errors in {fname}")
            if digest in seen_hashes:
                gpu_proof_errors.append(f"duplicate PNG bytes between {seen_hashes[digest]} and {fname}")
            seen_hashes[digest] = fname

    orphans: list[str] = []
    stale_aliases: list[str] = []
    stale_grok2: list[str] = []
    corrupt_pngs: list[str] = []

    for folder_name, folder, tracked in (
        ("evidence", evidence_dir, tracked_evidence),
        ("screenshots", screenshots_dir, tracked_screenshots),
    ):
        for png in sorted(folder.glob("*.png")):
            raw_bytes = png.read_bytes()
            if not (raw_bytes.startswith(PNG_SIG) and raw_bytes.endswith(PNG_IEND)):
                corrupt_pngs.append(f"{folder_name}/{png.name}")
            if png.name.startswith("grok2-"):
                stale_grok2.append(f"{folder_name}/{png.name}")
            if png.name in tracked:
                continue
            canon_name = _canonical_pitch_name(png.name)
            if canon_name and canon_name in tracked_evidence:
                canon_path = evidence_dir / canon_name
                if not canon_path.is_file() or raw_bytes != canon_path.read_bytes():
                    stale_aliases.append(f"{folder_name}/{png.name} != evidence/{canon_name}")
            else:
                orphans.append(f"{folder_name}/{png.name}")

    return {
        "source_drift": source_drift,
        "stale_grok2": stale_grok2,
        "stale_aliases": stale_aliases,
        "orphans": orphans,
        "corrupt_pngs": corrupt_pngs,
        "gpu_proof_errors": gpu_proof_errors,
    }


class TestEvidenceHygiene(unittest.TestCase):
    def test_no_orphan_or_stale_evidence_pngs(self) -> None:
        report = audit_evidence_tree(ROOT)
        self.assertEqual(report["source_drift"], [], f"Manifest source drift: {report['source_drift']}")
        self.assertEqual(report["stale_grok2"], [], f"Stale grok2 captures present: {report['stale_grok2']}")
        self.assertEqual(report["stale_aliases"], [], f"Stale pitch aliases: {report['stale_aliases']}")
        self.assertEqual(report["orphans"], [], f"Untracked orphan PNGs: {report['orphans']}")
        self.assertEqual(report["corrupt_pngs"], [], f"PNG missing header/IEND: {report['corrupt_pngs']}")
        self.assertEqual(report["gpu_proof_errors"], [], f"GPU proof errors: {report['gpu_proof_errors']}")
        self.assertTrue(
            (ROOT / "evidence" / "studio-gpu-proof.json").is_file(),
            "evidence/studio-gpu-proof.json must exist with live RTX 3060 desktop & mobile proof",
        )

    def test_audit_catches_orphans_stale_aliases_grok2_and_source_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("evidence", "screenshots", "demo_submission"):
                (root / rel).mkdir(parents=True)
            deck = b"<html>deck</html>"
            idx = b"<html>index</html>"
            insp = b"<html>inspector</html>"
            retry = b"{}"
            (root / "demo_submission/DEMO_DAY_DECK.html").write_bytes(deck)
            (root / "index.html").write_bytes(idx)
            (root / "inspector.html").write_bytes(insp)
            (root / "demo_submission/inspector-jupiter-retry.json").write_bytes(retry)

            canon = PNG_SIG + b"canon" + PNG_IEND
            (root / "evidence/pitch-overview-1440x900.png").write_bytes(canon)
            (root / "evidence/pitch-1440x900.png").write_bytes(canon)
            (root / "screenshots/pitch-desktop-1440x900.png").write_bytes(canon)
            (root / "evidence/vscode-ready-1440x900.png").write_bytes(canon)

            (root / "evidence/viewport-report.json").write_text(json.dumps({
                "deck_sha256": sha256(deck).hexdigest(),
                "source_sha256": {
                    "index.html": sha256(idx).hexdigest(),
                    "inspector.html": sha256(insp).hexdigest(),
                },
                "captures": [{"file": "pitch-overview-1440x900.png"}],
            }), encoding="utf-8")
            (root / "evidence/browser-actions.json").write_text(json.dumps({
                "source_sha256": {
                    "index.html": sha256(idx).hexdigest(),
                    "inspector.html": sha256(insp).hexdigest(),
                    "demo_submission/inspector-jupiter-retry.json": sha256(retry).hexdigest(),
                },
                "actions": [],
            }), encoding="utf-8")
            (root / "evidence/vscode-quick-fix.json").write_text(json.dumps({
                "screenshots": {"vscode-ready-1440x900.png": sha256(canon).hexdigest()},
                "preview_diff": {"screenshots": {}},
                "gpu_triage": {"screenshots": {}},
                "close_vault": {"screenshots": {}},
            }), encoding="utf-8")

            clean = audit_evidence_tree(root)
            self.assertEqual(
                clean,
                {
                    "source_drift": [],
                    "stale_grok2": [],
                    "stale_aliases": [],
                    "orphans": [],
                    "corrupt_pngs": [],
                    "gpu_proof_errors": [],
                },
            )

            # Inject 5 defects (including truncated PNG missing IEND) and verify all are caught.
            (root / "evidence/untracked.png").write_bytes(canon)
            (root / "evidence/grok2-home-390x844.png").write_bytes(canon)
            (root / "screenshots/pitch-desktop-1440x900.png").write_bytes(PNG_SIG + b"stale")
            (root / "index.html").write_bytes(b"<html>modified</html>")

            dirty = audit_evidence_tree(root)
            self.assertEqual(dirty["orphans"], ["evidence/grok2-home-390x844.png", "evidence/untracked.png"])
            self.assertEqual(dirty["stale_grok2"], ["evidence/grok2-home-390x844.png"])
            self.assertEqual(dirty["stale_aliases"], ["screenshots/pitch-desktop-1440x900.png != evidence/pitch-overview-1440x900.png"])
            self.assertEqual(dirty["corrupt_pngs"], ["screenshots/pitch-desktop-1440x900.png"])
            self.assertEqual(len(dirty["source_drift"]), 2)

    def test_verify_clean_log_matches_current_vsix_and_index(self) -> None:
        vsix_sha = sha256((ROOT / "vscode-extension/solguard-vscode-2.0.0.vsix").read_bytes()).hexdigest()
        index_sha = sha256((ROOT / "index.html").read_bytes()).hexdigest()
        clean_log = (ROOT / "evidence/verify-clean.txt").read_text(encoding="utf-8")
        evidence_readme = (ROOT / "evidence/README.md").read_text(encoding="utf-8")

        self.assertIn("bash verify.sh · exit 0", clean_log)
        self.assertIn(f"{vsix_sha}  vscode-extension/solguard-vscode-2.0.0.vsix", clean_log)
        self.assertIn(f"{index_sha}  index.html", clean_log)
        self.assertIn("LABELED_BENCHMARK_GATE PASS: 92 cases", clean_log)
        for retired in RETIRED_VSIX_PREFIXES:
            self.assertNotIn(retired, clean_log, f"evidence/verify-clean.txt cites retired VSIX {retired}")
            self.assertNotIn(retired, evidence_readme, f"evidence/README.md cites retired VSIX {retired}")

    def test_audit_supports_post_zone2_verified_gpu_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("evidence", "screenshots", "demo_submission"):
                (root / rel).mkdir(parents=True)
            deck = b"<html>deck</html>"
            idx = b"<html>index</html>"
            insp = b"<html>inspector</html>"
            retry = b"{}"
            (root / "demo_submission/DEMO_DAY_DECK.html").write_bytes(deck)
            (root / "index.html").write_bytes(idx)
            (root / "inspector.html").write_bytes(insp)
            (root / "demo_submission/inspector-jupiter-retry.json").write_bytes(retry)

            live_gpu_png = PNG_SIG + b"live-rtx3060" + PNG_IEND
            (root / "evidence/vscode-gpu-1440x900.png").write_bytes(live_gpu_png)
            (root / "evidence/viewport-report.json").write_text(json.dumps({
                "deck_sha256": sha256(deck).hexdigest(),
                "source_sha256": {
                    "index.html": sha256(idx).hexdigest(),
                    "inspector.html": sha256(insp).hexdigest(),
                },
                "captures": [],
            }), encoding="utf-8")
            (root / "evidence/browser-actions.json").write_text(json.dumps({
                "source_sha256": {
                    "index.html": sha256(idx).hexdigest(),
                    "inspector.html": sha256(insp).hexdigest(),
                    "demo_submission/inspector-jupiter-retry.json": sha256(retry).hexdigest(),
                },
                "actions": [],
            }), encoding="utf-8")
            (root / "evidence/vscode-quick-fix.json").write_text(json.dumps({
                "screenshots": {},
                "preview_diff": {"screenshots": {}},
                "gpu_triage": {
                    "status": "verified",
                    "verified": True,
                    "screenshots": {"vscode-gpu-1440x900.png": sha256(live_gpu_png).hexdigest()},
                },
                "close_vault": {"screenshots": {}},
            }), encoding="utf-8")

            promoted = audit_evidence_tree(root)
            self.assertEqual(
                promoted,
                {
                    "source_drift": [],
                    "stale_grok2": [],
                    "stale_aliases": [],
                    "orphans": [],
                    "corrupt_pngs": [],
                    "gpu_proof_errors": [],
                },
            )

            # Leaving the deleted offline toast PNG behind after live promotion must fail as an orphan.
            (root / "evidence/vscode-gpu-offline-1440x900.png").write_bytes(PNG_SIG + b"offline" + PNG_IEND)
            leftover = audit_evidence_tree(root)
            self.assertEqual(leftover["orphans"], ["evidence/vscode-gpu-offline-1440x900.png"])


if __name__ == "__main__":
    unittest.main()
