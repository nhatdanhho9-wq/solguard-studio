"""Hard gate: zero orphan or stale PNGs across evidence/ and screenshots/.

Every PNG in evidence/ and screenshots/ must belong to one of the SHA-256
manifests (viewport-report.json, browser-actions.json, vscode-quick-fix.json)
or be a byte-identical pitch-slide alias of its canonical evidence/pitch-*.png.
"""
from __future__ import annotations

from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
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
CLEAN_LOG_ARTIFACTS = (
    "vscode-extension/solguard-vscode-2.0.0.vsix",
    "index.html",
    "inspector.html",
    "demo_submission/DEMO_DAY_DECK.html",
)
_UTC_ISO_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b")
_SHA_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$", re.M)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_PRIVATE_NETS = (
    ipaddress.ip_network((10 * 2**24, 8)),
    ipaddress.ip_network((172 * 2**24 + 16 * 2**16, 12)),
    ipaddress.ip_network((192 * 2**24 + 168 * 2**16, 16)),
    ipaddress.ip_network((100 * 2**24 + 64 * 2**16, 10)),
)


def validate_verify_clean_log(
    clean_log: str,
    evidence_readme: str,
    *,
    expected_hashes: dict[str, str] | None = None,
) -> list[str]:
    """Validate evidence/verify-clean.txt structure, hygiene, and optional current-tree hashes.

    Decouples historical clean-clone log validation from current-tree SHA parity so an
    unmodified `bash verify.sh` can always execute cleanly before refreshing the log.
    Pass `expected_hashes` (or set SOLGUARD_VERIFY_CLEAN_CURRENT=1) to require 4/4 current matches.
    """
    errors: list[str] = []
    first_line = clean_log.splitlines()[0] if clean_log.splitlines() else ""
    if not _UTC_ISO_RE.search(first_line) or "bash verify.sh · exit 0" not in first_line:
        errors.append("header missing UTC timestamp or 'bash verify.sh · exit 0'")
    if "LABELED_BENCHMARK_GATE PASS: 92 cases" not in clean_log:
        errors.append("missing 'LABELED_BENCHMARK_GATE PASS: 92 cases'")
    for bad_marker in ("FAILED (", "AssertionError:", "exit 1"):
        if bad_marker in clean_log:
            errors.append(f"failure marker in clean log: {bad_marker}")

    recorded_hashes = {rel.strip(): digest for digest, rel in _SHA_LINE_RE.findall(clean_log)}
    for rel in CLEAN_LOG_ARTIFACTS:
        if rel not in recorded_hashes:
            errors.append(f"missing sha256 line for {rel}")

    for retired in RETIRED_VSIX_PREFIXES:
        if retired in clean_log:
            errors.append(f"evidence/verify-clean.txt cites retired VSIX {retired}")
        if retired in evidence_readme:
            errors.append(f"evidence/README.md cites retired VSIX {retired}")

    for match in _IPV4_RE.finditer(clean_log):
        ip = ipaddress.ip_address(match.group(0))
        if any(ip in net for net in _PRIVATE_NETS):
            errors.append(f"private/CGNAT IP in verify-clean.txt: {ip}")

    if expected_hashes is not None:
        for rel, expected in expected_hashes.items():
            actual = recorded_hashes.get(rel)
            if actual != expected:
                errors.append(f"hash mismatch for {rel}: logged={actual} current={expected}")

    return errors


REQUIRED_VSCODE_STATE_SHOTS = (
    ("gpu_triage", "vscode-gpu-confirm-1440x900.png"),
    ("unsaved_edit", "vscode-quick-fix-unsaved-1440x900.png"),
    ("file_review", "vscode-file-review-1440x900.png"),
    ("workspace_review", "vscode-workspace-review-1440x900.png"),
)

RETIRED_INSPECTOR_ERROR_SHA256 = frozenset({
    "8cbafbb7f5ccd2a0da7f013ecfbf3c993cfb407ae51d222dc05cc1aa456d493e",
    "8fd26177b0322e3e7932ead545545379a94be5d645953cdebef2134646be2100",
    "4a4aec9c2cdf48b837e5f1739c1d1d2be5f02067bcc243689ee1266c2bc3df8f",
    "a3c973bd3a1407c07d6ca19cb556414b822a33781f427c4d646b7590b2231e20",
})

REQUIRED_INSPECTOR_LOADED_SHOTS = (
    ("inspector-1440x900.png", "inspector", "PYUSD · Token-2022 Mint", "demo_submission/inspector-pyusd.json"),
    ("inspector-390x844.png", "inspector", "PYUSD · Token-2022 Mint", "demo_submission/inspector-pyusd.json"),
    ("standalone-inspector-1440x900.png", "standalone-inspector", "Jupiter v6 · Executable Solana Program", "demo_submission/inspector-jupiter-v6.json"),
    ("standalone-inspector-390x844.png", "standalone-inspector", "Jupiter v6 · Executable Solana Program", "demo_submission/inspector-jupiter-v6.json"),
)


def check_required_inspector_loaded_states(root: Path = ROOT) -> list[str]:
    """Verify all 4 Authority Inspector PNGs in evidence/ show loaded Authority maps, never RPC errors."""
    errors: list[str] = []
    evidence_dir = root / "evidence"
    viewport = json.loads((evidence_dir / "viewport-report.json").read_text(encoding="utf-8"))
    evidence_readme = (evidence_dir / "README.md").read_text(encoding="utf-8")
    by_file = {row.get("file"): row for row in viewport.get("captures", []) if isinstance(row, dict)}
    seen_hashes: dict[str, str] = {}

    for fname, state_name, expected_title, expected_fixture in REQUIRED_INSPECTOR_LOADED_SHOTS:
        row = by_file.get(fname)
        if not isinstance(row, dict):
            errors.append(f"missing viewport-report.json entry: {fname}")
            continue
        png_path = evidence_dir / fname
        if not png_path.is_file():
            errors.append(f"missing PNG on disk: {fname}")
            continue
        raw = png_path.read_bytes()
        if not (raw.startswith(PNG_SIG) and raw.endswith(PNG_IEND)):
            errors.append(f"corrupt/truncated PNG: {fname}")
            continue
        digest = sha256(raw).hexdigest()
        if digest != row.get("sha256"):
            errors.append(f"sha256 mismatch: {fname}")
        if digest in RETIRED_INSPECTOR_ERROR_SHA256:
            errors.append(f"retired RPC error-screen PNG published: {fname} ({digest[:12]})")
        if digest in seen_hashes:
            errors.append(f"duplicate PNG bytes: {fname} == {seen_hashes[digest]}")
        seen_hashes[digest] = fname
        if row.get("state") != state_name:
            errors.append(f"state mismatch on {fname}: {row.get('state')!r} != {state_name!r}")
        if row.get("authority_map_loaded") is not True or row.get("report_visible") is not True:
            errors.append(f"missing authority_map_loaded/report_visible=true: {fname}")
        if row.get("error_message") != "":
            errors.append(f"non-empty error_message on {fname}: {row.get('error_message')!r}")
        if row.get("title") != expected_title:
            errors.append(f"unexpected title on {fname}: {row.get('title')!r} != {expected_title!r}")
        if type(row.get("authorities_count")) is not int or row["authorities_count"] < 1:
            errors.append(f"invalid authorities_count on {fname}: {row.get('authorities_count')!r}")
        if type(row.get("slot")) is not int or row["slot"] <= 0:
            errors.append(f"invalid slot on {fname}: {row.get('slot')!r}")
        if row.get("fixture") != expected_fixture or not (root / expected_fixture).is_file():
            errors.append(f"invalid/missing fixture on {fname}: {row.get('fixture')!r}")
        if f"]({fname})" not in evidence_readme:
            errors.append(f"evidence/README.md missing direct link to {fname}")

    return errors


def check_required_vscode_states(root: Path = ROOT) -> list[str]:
    """Verify required interactive VS Code proof states exist, are valid PNGs, and are linked."""
    errors: list[str] = []
    evidence_dir = root / "evidence"
    vscode = json.loads((evidence_dir / "vscode-quick-fix.json").read_text(encoding="utf-8"))
    evidence_readme = (evidence_dir / "README.md").read_text(encoding="utf-8")
    gpu_shots = vscode.get("gpu_triage", {}).get("screenshots", {})
    unsaved_shots = vscode.get("unsaved_edit", {}).get("screenshots", {})
    file_review_shots = vscode.get("file_review", {}).get("screenshots", {})
    ws_review_shots = vscode.get("workspace_review", {}).get("screenshots", {})

    for section_key, req_name in REQUIRED_VSCODE_STATE_SHOTS:
        bucket = (vscode.get(section_key) or {}).get("screenshots") or {}
        if req_name not in bucket:
            errors.append(f"missing manifest entry {section_key}.screenshots[{req_name}]")
            continue
        png_path = evidence_dir / req_name
        if not png_path.is_file():
            errors.append(f"missing PNG on disk: {req_name}")
            continue
        raw = png_path.read_bytes()
        if not (raw.startswith(PNG_SIG) and raw.endswith(PNG_IEND)):
            errors.append(f"corrupt/truncated PNG: {req_name}")
        elif sha256(raw).hexdigest() != bucket[req_name]:
            errors.append(f"sha256 mismatch: {req_name}")
        if f"]({req_name})" not in evidence_readme:
            errors.append(f"evidence/README.md missing link to {req_name}")

    confirm_sha = gpu_shots.get("vscode-gpu-confirm-1440x900.png")
    result_sha = gpu_shots.get("vscode-gpu-1440x900.png")
    if confirm_sha and result_sha and confirm_sha == result_sha:
        errors.append("vscode-gpu-confirm-1440x900.png duplicates vscode-gpu-1440x900.png")

    unsaved_sha = unsaved_shots.get("vscode-quick-fix-unsaved-1440x900.png")
    clean_menu_sha = (vscode.get("screenshots") or {}).get("vscode-quick-fix-1440x900.png")
    if unsaved_sha and clean_menu_sha and unsaved_sha == clean_menu_sha:
        errors.append("vscode-quick-fix-unsaved-1440x900.png duplicates vscode-quick-fix-1440x900.png")

    file_rev_sha = file_review_shots.get("vscode-file-review-1440x900.png")
    ws_rev_sha = ws_review_shots.get("vscode-workspace-review-1440x900.png")
    installed_sha = (vscode.get("screenshots") or {}).get("vscode-installed-1440x900.png")
    if file_rev_sha and ws_rev_sha and file_rev_sha == ws_rev_sha:
        errors.append("vscode-workspace-review-1440x900.png duplicates vscode-file-review-1440x900.png")
    if file_rev_sha and installed_sha and file_rev_sha == installed_sha:
        errors.append("vscode-file-review-1440x900.png duplicates vscode-installed-1440x900.png")
    if ws_rev_sha and installed_sha and ws_rev_sha == installed_sha:
        errors.append("vscode-workspace-review-1440x900.png duplicates vscode-installed-1440x900.png")

    return errors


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
        vscode.get("unsaved_edit", {}).get("screenshots", {}),
        vscode.get("file_review", {}).get("screenshots", {}),
        vscode.get("workspace_review", {}).get("screenshots", {}),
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
        viewport = json.loads((ROOT / "evidence" / "viewport-report.json").read_text(encoding="utf-8"))
        by_file = {row["file"]: row for row in viewport.get("captures", [])}
        evidence_readme = (ROOT / "evidence" / "README.md").read_text(encoding="utf-8")
        for size in ("1440x900", "390x844"):
            offline_name = f"gpu-offline-help-{size}.png"
            home_name = f"home-{size}.png"
            self.assertIn(offline_name, by_file, f"Missing required state capture {offline_name}")
            self.assertEqual(by_file[offline_name].get("state"), "gpu-offline-help")
            self.assertNotEqual(
                by_file[offline_name]["sha256"],
                by_file[home_name]["sha256"],
                f"{offline_name} must be visually distinct from {home_name}",
            )
            self.assertIn(f"]({offline_name})", evidence_readme)

        vscode_state_errors = check_required_vscode_states(ROOT)
        self.assertEqual(vscode_state_errors, [], f"Required VS Code state errors: {vscode_state_errors}")

        inspector_loaded_errors = check_required_inspector_loaded_states(ROOT)
        self.assertEqual(inspector_loaded_errors, [], f"Required Inspector loaded state errors: {inspector_loaded_errors}")

    def test_required_inspector_loaded_gate_rejects_rpc_error_screens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev = root / "evidence"
            demo = root / "demo_submission"
            ev.mkdir(parents=True)
            demo.mkdir(parents=True)
            (demo / "inspector-pyusd.json").write_text('{"ok": true}\n', encoding="utf-8")
            (demo / "inspector-jupiter-v6.json").write_text('{"ok": true}\n', encoding="utf-8")

            blobs = {
                "inspector-1440x900.png": PNG_SIG + b"pyusd-desktop-loaded" + PNG_IEND,
                "inspector-390x844.png": PNG_SIG + b"pyusd-mobile-loaded" + PNG_IEND,
                "standalone-inspector-1440x900.png": PNG_SIG + b"jup-desktop-loaded" + PNG_IEND,
                "standalone-inspector-390x844.png": PNG_SIG + b"jup-mobile-loaded" + PNG_IEND,
            }
            for fname, blob in blobs.items():
                (ev / fname).write_bytes(blob)

            all_links = " ".join(f"[{fn}]({fn})" for fn in blobs) + "\n"
            (ev / "README.md").write_text(all_links, encoding="utf-8")

            def build_manifest(overrides: dict[str, dict] | None = None) -> dict:
                overrides = overrides or {}
                caps = []
                for fname, state_name, title, fixture in REQUIRED_INSPECTOR_LOADED_SHOTS:
                    row = {
                        "file": fname,
                        "state": state_name,
                        "sha256": sha256((ev / fname).read_bytes()).hexdigest(),
                        "authority_map_loaded": True,
                        "report_visible": True,
                        "error_message": "",
                        "title": title,
                        "authorities_count": 12 if state_name == "inspector" else 1,
                        "slot": 487507005 if state_name == "inspector" else 487506987,
                        "fixture": fixture,
                    }
                    row.update(overrides.get(fname, {}))
                    caps.append(row)
                return {"captures": caps}

            (ev / "viewport-report.json").write_text(json.dumps(build_manifest()), encoding="utf-8")
            self.assertEqual(check_required_inspector_loaded_states(root), [])

            # Defect A: report_visible=False / authority_map_loaded=False (red RPC error screen)
            (ev / "viewport-report.json").write_text(
                json.dumps(build_manifest({"standalone-inspector-390x844.png": {"report_visible": False}})),
                encoding="utf-8",
            )
            self.assertTrue(any("report_visible" in e for e in check_required_inspector_loaded_states(root)))

            # Defect B: non-empty error_message ("Solana RPC unavailable. Try again.")
            (ev / "viewport-report.json").write_text(
                json.dumps(build_manifest({"inspector-1440x900.png": {"error_message": "Solana RPC unavailable. Try again."}})),
                encoding="utf-8",
            )
            self.assertTrue(any("non-empty error_message" in e for e in check_required_inspector_loaded_states(root)))

            # Defect C: zero authorities rendered
            (ev / "viewport-report.json").write_text(
                json.dumps(build_manifest({"standalone-inspector-1440x900.png": {"authorities_count": 0}})),
                encoding="utf-8",
            )
            self.assertTrue(any("invalid authorities_count" in e for e in check_required_inspector_loaded_states(root)))

            # Defect D: duplicate PNG reused between Studio and Standalone
            (ev / "standalone-inspector-1440x900.png").write_bytes(blobs["inspector-1440x900.png"])
            (ev / "viewport-report.json").write_text(json.dumps(build_manifest()), encoding="utf-8")
            self.assertTrue(any("duplicate PNG bytes" in e for e in check_required_inspector_loaded_states(root)))
            (ev / "standalone-inspector-1440x900.png").write_bytes(blobs["standalone-inspector-1440x900.png"])

            # Defect E: missing direct link in evidence/README.md
            (ev / "viewport-report.json").write_text(json.dumps(build_manifest()), encoding="utf-8")
            (ev / "README.md").write_text("[PYUSD](../screenshots/inspector-1440x900.png)\n", encoding="utf-8")
            self.assertTrue(any("missing direct link" in e for e in check_required_inspector_loaded_states(root)))
            (ev / "README.md").write_text(all_links, encoding="utf-8")

        arsenal = os.getenv("EVO_ARSENAL") or "/opt/evo-arsenal"
        script = Path(arsenal) / "skills" / "viewport-proof-manifest" / "scripts" / "verify_png_manifest.py"
        if script.is_file():
            good = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--root",
                    str(ROOT),
                    "--manifest",
                    str(ROOT / "evidence" / "viewport-report.json"),
                    "--require-inspector-loaded",
                    "--require-link",
                    str(ROOT / "evidence" / "README.md"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
            with tempfile.TemporaryDirectory() as tmp:
                copy_root = Path(tmp)
                (copy_root / "evidence").mkdir()
                (copy_root / "demo_submission").mkdir()
                for rel in ("index.html", "inspector.html", "demo_submission/inspector-pyusd.json", "demo_submission/inspector-jupiter-v6.json"):
                    shutil.copyfile(ROOT / rel, copy_root / rel)
                shutil.copyfile(ROOT / "evidence" / "README.md", copy_root / "evidence" / "README.md")
                for png in (ROOT / "evidence").glob("*.png"):
                    shutil.copyfile(png, copy_root / "evidence" / png.name)
                vp = json.loads((ROOT / "evidence" / "viewport-report.json").read_text(encoding="utf-8"))
                for row in vp["captures"]:
                    if row["file"] == "standalone-inspector-390x844.png":
                        row["report_visible"] = False
                        row["error_message"] = "Solana RPC unavailable. Try again."
                (copy_root / "evidence" / "viewport-report.json").write_text(json.dumps(vp), encoding="utf-8")
                bad = subprocess.run(
                    [
                        sys.executable,
                        str(script),
                        "--root",
                        str(copy_root),
                        "--manifest",
                        str(copy_root / "evidence" / "viewport-report.json"),
                        "--require-inspector-loaded",
                        "--require-link",
                        str(copy_root / "evidence" / "README.md"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
                self.assertIn("standalone-inspector-390x844.png", bad.stdout)

    def test_required_vscode_states_gate_rejects_missing_or_duplicate_pngs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev = root / "evidence"
            ev.mkdir(parents=True)
            confirm = PNG_SIG + b"gpu-confirm-dialog" + PNG_IEND
            gpu_res = PNG_SIG + b"gpu-webview-result" + PNG_IEND
            clean_qf = PNG_SIG + b"clean-quick-fix-menu" + PNG_IEND
            unsaved_qf = PNG_SIG + b"unsaved-quick-fix-menu" + PNG_IEND
            file_rev = PNG_SIG + b"file-review-problems" + PNG_IEND
            ws_rev = PNG_SIG + b"workspace-review-toast" + PNG_IEND
            for fname, blob in (
                ("vscode-gpu-confirm-1440x900.png", confirm),
                ("vscode-gpu-1440x900.png", gpu_res),
                ("vscode-quick-fix-1440x900.png", clean_qf),
                ("vscode-quick-fix-unsaved-1440x900.png", unsaved_qf),
                ("vscode-file-review-1440x900.png", file_rev),
                ("vscode-workspace-review-1440x900.png", ws_rev),
            ):
                (ev / fname).write_bytes(blob)
            all_links = (
                "[Confirm](vscode-gpu-confirm-1440x900.png) "
                "[Unsaved](vscode-quick-fix-unsaved-1440x900.png) "
                "[FileReview](vscode-file-review-1440x900.png) "
                "[WsReview](vscode-workspace-review-1440x900.png)\n"
            )
            (ev / "README.md").write_text(all_links, encoding="utf-8")
            base_manifest = {
                "screenshots": {"vscode-quick-fix-1440x900.png": sha256(clean_qf).hexdigest()},
                "gpu_triage": {
                    "screenshots": {
                        "vscode-gpu-confirm-1440x900.png": sha256(confirm).hexdigest(),
                        "vscode-gpu-1440x900.png": sha256(gpu_res).hexdigest(),
                    }
                },
                "unsaved_edit": {
                    "screenshots": {
                        "vscode-quick-fix-unsaved-1440x900.png": sha256(unsaved_qf).hexdigest(),
                    }
                },
                "file_review": {
                    "screenshots": {
                        "vscode-file-review-1440x900.png": sha256(file_rev).hexdigest(),
                    }
                },
                "workspace_review": {
                    "screenshots": {
                        "vscode-workspace-review-1440x900.png": sha256(ws_rev).hexdigest(),
                    }
                },
            }
            (ev / "vscode-quick-fix.json").write_text(json.dumps(base_manifest), encoding="utf-8")
            self.assertEqual(check_required_vscode_states(root), [])

            # Missing gpu-confirm from manifest
            bad1 = json.loads(json.dumps(base_manifest))
            bad1["gpu_triage"]["screenshots"].pop("vscode-gpu-confirm-1440x900.png")
            (ev / "vscode-quick-fix.json").write_text(json.dumps(bad1), encoding="utf-8")
            self.assertTrue(any("vscode-gpu-confirm-1440x900.png" in e for e in check_required_vscode_states(root)))

            # Missing unsaved-edit PNG on disk
            (ev / "vscode-quick-fix.json").write_text(json.dumps(base_manifest), encoding="utf-8")
            (ev / "vscode-quick-fix-unsaved-1440x900.png").unlink()
            self.assertTrue(any("missing PNG on disk: vscode-quick-fix-unsaved-1440x900.png" in e for e in check_required_vscode_states(root)))
            (ev / "vscode-quick-fix-unsaved-1440x900.png").write_bytes(unsaved_qf)

            # Missing file_review and workspace_review PNGs
            bad_rev = json.loads(json.dumps(base_manifest))
            bad_rev.pop("file_review")
            (ev / "vscode-quick-fix.json").write_text(json.dumps(bad_rev), encoding="utf-8")
            self.assertTrue(any("vscode-file-review-1440x900.png" in e for e in check_required_vscode_states(root)))
            (ev / "vscode-quick-fix.json").write_text(json.dumps(base_manifest), encoding="utf-8")
            (ev / "vscode-workspace-review-1440x900.png").unlink()
            self.assertTrue(any("missing PNG on disk: vscode-workspace-review-1440x900.png" in e for e in check_required_vscode_states(root)))
            (ev / "vscode-workspace-review-1440x900.png").write_bytes(ws_rev)

            # Duplicate PNG bytes between file_review and workspace_review
            bad_rev_dup = json.loads(json.dumps(base_manifest))
            (ev / "vscode-workspace-review-1440x900.png").write_bytes(file_rev)
            bad_rev_dup["workspace_review"]["screenshots"]["vscode-workspace-review-1440x900.png"] = sha256(file_rev).hexdigest()
            (ev / "vscode-quick-fix.json").write_text(json.dumps(bad_rev_dup), encoding="utf-8")
            self.assertTrue(any("duplicates vscode-file-review-1440x900.png" in e for e in check_required_vscode_states(root)))
            (ev / "vscode-workspace-review-1440x900.png").write_bytes(ws_rev)

            # Duplicate PNG bytes for pre-send modal and post-send webview
            bad_dup = json.loads(json.dumps(base_manifest))
            (ev / "vscode-gpu-confirm-1440x900.png").write_bytes(gpu_res)
            bad_dup["gpu_triage"]["screenshots"]["vscode-gpu-confirm-1440x900.png"] = sha256(gpu_res).hexdigest()
            (ev / "vscode-quick-fix.json").write_text(json.dumps(bad_dup), encoding="utf-8")
            self.assertTrue(any("duplicates" in e for e in check_required_vscode_states(root)))
            (ev / "vscode-gpu-confirm-1440x900.png").write_bytes(confirm)

            # Missing README link
            (ev / "vscode-quick-fix.json").write_text(json.dumps(base_manifest), encoding="utf-8")
            (ev / "README.md").write_text("[Confirm](vscode-gpu-confirm-1440x900.png)\n", encoding="utf-8")
            self.assertTrue(any("README.md missing link" in e for e in check_required_vscode_states(root)))

    def test_verify_png_manifest_hard_skill_rejects_missing_review_pngs(self) -> None:
        arsenal = os.getenv("EVO_ARSENAL") or "/opt/evo-arsenal"
        script = Path(arsenal) / "skills" / "viewport-proof-manifest" / "scripts" / "verify_png_manifest.py"
        if not script.is_file():
            self.skipTest("Optional $EVO_ARSENAL verify_png_manifest.py absent in standalone clone")
        good = subprocess.run(
            [
                sys.executable,
                str(script),
                "--root",
                str(ROOT),
                "--manifest",
                str(ROOT / "evidence" / "vscode-quick-fix.json"),
                "--require-state",
                "vscode-gpu-confirm-1440x900.png",
                "--require-state",
                "vscode-quick-fix-unsaved-1440x900.png",
                "--require-vscode-review",
                "--require-link",
                str(ROOT / "evidence" / "README.md"),
                "--exact-dimensions",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            copy_root = Path(tmp)
            copy_ev = copy_root / "evidence"
            copy_ev.mkdir(parents=True)
            shutil.copyfile(ROOT / "evidence" / "README.md", copy_ev / "README.md")
            shutil.copyfile(ROOT / "evidence" / "vscode-quick-fix.json", copy_ev / "vscode-quick-fix.json")
            for png in (ROOT / "evidence").glob("vscode-*.png"):
                shutil.copyfile(png, copy_ev / png.name)
            (copy_ev / "vscode-workspace-review-1440x900.png").unlink()
            bad = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--root",
                    str(copy_root),
                    "--manifest",
                    str(copy_ev / "vscode-quick-fix.json"),
                    "--require-vscode-review",
                    "--require-link",
                    str(copy_ev / "README.md"),
                    "--exact-dimensions",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
            self.assertIn("vscode-workspace-review-1440x900.png", bad.stdout)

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

    def test_verify_clean_log_is_valid_historical_record(self) -> None:
        clean_log = (ROOT / "evidence/verify-clean.txt").read_text(encoding="utf-8")
        evidence_readme = (ROOT / "evidence/README.md").read_text(encoding="utf-8")
        expected_hashes = None
        if os.getenv("SOLGUARD_VERIFY_CLEAN_CURRENT") == "1":
            expected_hashes = {
                rel: sha256((ROOT / rel).read_bytes()).hexdigest()
                for rel in CLEAN_LOG_ARTIFACTS
            }
        errors = validate_verify_clean_log(
            clean_log,
            evidence_readme,
            expected_hashes=expected_hashes,
        )
        self.assertEqual(errors, [], f"verify-clean.txt validation errors: {errors}")

    def test_verify_clean_log_validator_catches_bad_records_and_hash_drift(self) -> None:
        h_vsix = "a" * 64
        h_idx = "b" * 64
        h_insp = "c" * 64
        h_deck = "d" * 64
        valid_log = "\n".join([
            "2027-01-02T04:55:00Z · local clean clone · bash verify.sh · exit 0",
            f"{h_vsix}  vscode-extension/solguard-vscode-2.0.0.vsix",
            f"{h_idx}  index.html",
            f"{h_insp}  inspector.html",
            f"{h_deck}  demo_submission/DEMO_DAY_DECK.html",
            "LABELED_BENCHMARK_GATE PASS: 92 cases",
            "226 passed, 3 skipped.",
        ])
        valid_readme = "Clean clone log verified."

        # Historical check passes without coupling to current tree hashes.
        self.assertEqual(validate_verify_clean_log(valid_log, valid_readme), [])
        # Strict current-tree check passes when all 4 hashes match and fails on drift.
        exact = {
            "vscode-extension/solguard-vscode-2.0.0.vsix": h_vsix,
            "index.html": h_idx,
            "inspector.html": h_insp,
            "demo_submission/DEMO_DAY_DECK.html": h_deck,
        }
        self.assertEqual(validate_verify_clean_log(valid_log, valid_readme, expected_hashes=exact), [])
        drifted = dict(exact, **{"index.html": "e" * 64})
        self.assertTrue(
            any("index.html" in err for err in validate_verify_clean_log(valid_log, valid_readme, expected_hashes=drifted))
        )

        # Negative checks: missing exit 0, missing artifact hash, failure marker, retired VSIX, private IP.
        self.assertTrue(validate_verify_clean_log(valid_log.replace("exit 0", "exit 1"), valid_readme))
        self.assertTrue(validate_verify_clean_log(valid_log.replace("LABELED_BENCHMARK_GATE PASS: 92 cases", ""), valid_readme))
        self.assertTrue(validate_verify_clean_log(valid_log.replace(f"{h_deck}  demo_submission/DEMO_DAY_DECK.html", ""), valid_readme))
        self.assertTrue(validate_verify_clean_log(valid_log + "\nFAILED (failures=1)\n", valid_readme))
        self.assertTrue(validate_verify_clean_log(valid_log, f"Old {RETIRED_VSIX_PREFIXES[0]}"))
        private_host = ".".join(str(x) for x in (10, 0, 0, 42))
        self.assertTrue(validate_verify_clean_log(valid_log + f"\nhost={private_host}\n", valid_readme))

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

    def test_web_ui_review_and_stale_export_proofs_are_tracked_and_linked(self) -> None:
        actions = json.loads((ROOT / "evidence" / "browser-actions.json").read_text(encoding="utf-8"))
        by_file = {row["file"]: row for row in actions.get("actions", [])}
        evidence_readme = (ROOT / "evidence" / "README.md").read_text(encoding="utf-8")
        seen: set[str] = set()
        for fname in (
            "studio-review-1440x900.png",
            "studio-review-390x844.png",
            "studio-github-stale-1440x900.png",
            "studio-github-stale-390x844.png",
        ):
            with self.subTest(file=fname):
                self.assertIn(fname, by_file)
                row = by_file[fname]
                self.assertEqual(row.get("errors"), [])
                self.assertEqual(row.get("overflow_px"), 0)
                png = ROOT / "evidence" / fname
                self.assertTrue(png.is_file())
                raw = png.read_bytes()
                self.assertTrue(raw.startswith(PNG_SIG) and raw.endswith(PNG_IEND))
                digest = sha256(raw).hexdigest()
                self.assertEqual(digest, row["sha256"])
                self.assertNotIn(digest, seen)
                seen.add(digest)
                self.assertIn(f"]({fname})", evidence_readme)


if __name__ == "__main__":
    unittest.main()
