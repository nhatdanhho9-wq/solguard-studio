"""Keep the saved VS Code edit, local Anchor builds and screenshots in sync."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import unittest
from zipfile import ZipFile

from auditor import SAMPLE_VULNERABLE_VAULT, audit_anchor_source
from patch_suggester import suggest_patch

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
VSIX = ROOT / "vscode-extension/solguard-vscode-2.0.0.vsix"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
STALE_VSCODE_SHA256 = {
    "vscode-ready-1440x900.png": "6c042569bf55030790c80951a9d7811bb2f2eedc2882726671618b6b17d655d9",
    "vscode-hover-1440x900.png": "6bd1690759c75835d9ef08fe547d9ced36873d790f05e7d3f0da3c09c5622197",
}


def _assert_png_1440x900(case: unittest.TestCase, name: str, expected_digest: str) -> None:
    path = EVIDENCE / name
    case.assertTrue(path.is_file(), f"Missing VS Code proof screenshot: {name}")
    data = path.read_bytes()
    case.assertTrue(data.startswith(PNG_SIGNATURE), f"Invalid PNG header: {name}")
    width, height = struct.unpack(">II", data[16:24])
    case.assertEqual((width, height), (1440, 900), f"Unexpected PNG size for {name}")
    case.assertEqual(sha256(data).hexdigest(), expected_digest, f"SHA-256 mismatch for {name}")


class VSCodeProof(unittest.TestCase):
    def test_saved_edit_matches_the_compiled_vault(self):
        source = SAMPLE_VULNERABLE_VAULT
        filename = "vulnerable_vault.rs"
        before = audit_anchor_source(source, filename)["findings"]
        finding, = [f for f in before if f["rule_id"] == "SOL-003" and f["line"] == 14]
        patch = suggest_patch(source, finding)
        self.assertEqual((patch["start_line"], patch["end_line"]), (14, 14))
        replacement, = patch["patched_lines"]
        self.assertIn("vault.balance.checked_sub(amount)", replacement)
        self.assertNotIn("ErrorCode::MathOverflow", replacement)
        lines = source.split("\n")
        lines[13] = replacement
        saved = "\n".join(lines)
        after = audit_anchor_source(saved, filename)["findings"]
        self.assertEqual([f for f in before if f != finding], after)

        proof = json.loads((EVIDENCE / "vscode-quick-fix.json").read_text())
        self.assertEqual(proof["before_sha256"], sha256(source.encode()).hexdigest())
        self.assertEqual(proof["saved_line_14"], replacement)
        self.assertEqual(proof["vsix_sha256"], sha256(VSIX.read_bytes()).hexdigest())
        self.assertEqual((proof["diagnostics_before"], proof["diagnostics_after"]), (len(before), len(after)))
        with ZipFile(VSIX) as archive:
            self.assertEqual(proof["installed"], {
                name: sha256(archive.read(name)).hexdigest()
                for name in archive.namelist() if name.endswith((".js", ".py"))
            })
        self.assertEqual({b["anchor_lang"] for b in proof["builds"]}, {"0.31.1", "0.32.1"})
        for build in proof["builds"]:
            self.assertEqual(build["exit_code"], 0)
            self.assertEqual(build["source_sha256"], sha256(saved.encode()).hexdigest())
        expected_core = {
            name: sha256((EVIDENCE / name).read_bytes()).hexdigest()
            for state in ("ready", "installed", "hover", "quick-fix", "fixed")
            for name in [f"vscode-{state}-1440x900.png"]
        }
        self.assertEqual(proof["screenshots"], expected_core)
        for name, digest in expected_core.items():
            _assert_png_1440x900(self, name, digest)
            if name in STALE_VSCODE_SHA256:
                self.assertNotEqual(digest, STALE_VSCODE_SHA256[name], f"{name} reverted to stale capture")

    def test_preview_diff_and_gpu_triage_proofs_stay_separate_and_honest(self):
        proof = json.loads((EVIDENCE / "vscode-quick-fix.json").read_text())
        self.assertEqual(len(proof["screenshots"]), 5)

        source = SAMPLE_VULNERABLE_VAULT
        finding, = [f for f in audit_anchor_source(source, "vulnerable_vault.rs")["findings"]
                    if f["rule_id"] == "SOL-003" and f["line"] == 14]
        patch = suggest_patch(source, finding)
        diff_lines = patch["unified_diff"].splitlines()

        preview = proof["preview_diff"]
        self.assertEqual(preview["rule_id"], "SOL-003")
        self.assertEqual(preview["file"], "vulnerable_vault.rs")
        self.assertEqual(preview["line"], 14)
        self.assertEqual(preview["status"], "verified")
        self.assertIn(preview["removed_line"], diff_lines)
        self.assertIn(preview["added_line"], diff_lines)
        self.assertEqual(set(preview["screenshots"]), {"vscode-preview-1440x900.png"})
        _assert_png_1440x900(self, "vscode-preview-1440x900.png", preview["screenshots"]["vscode-preview-1440x900.png"])

        gpu = proof["gpu_triage"]
        self.assertEqual(gpu["rule_id"], "SOL-003")
        if gpu["status"] == "offline":
            self.assertIs(gpu["verified"], False)
            self.assertEqual(set(gpu["screenshots"]), {"vscode-gpu-offline-1440x900.png"})
            self.assertFalse((EVIDENCE / "vscode-gpu-1440x900.png").exists(),
                             "Offline GPU proof must not publish vscode-gpu-1440x900.png")
            _assert_png_1440x900(self, "vscode-gpu-offline-1440x900.png",
                                 gpu["screenshots"]["vscode-gpu-offline-1440x900.png"])
        elif gpu["status"] == "verified":
            self.assertIs(gpu["verified"], True)
            self.assertTrue(gpu.get("gpu_name"))
            self.assertEqual(set(gpu["screenshots"]), {"vscode-gpu-1440x900.png"})
            _assert_png_1440x900(self, "vscode-gpu-1440x900.png", gpu["screenshots"]["vscode-gpu-1440x900.png"])
        else:
            self.fail(f"Unexpected gpu_triage.status: {gpu['status']!r}")

        tracked = (
            set(proof["screenshots"])
            | set(preview["screenshots"])
            | set(gpu["screenshots"])
            | set(proof["close_vault"]["screenshots"])
        )
        on_disk = {p.name for p in EVIDENCE.glob("vscode-*.png")}
        self.assertEqual(on_disk, tracked)

    def test_saved_close_vault_is_an_independent_edit(self):
        source = SAMPLE_VULNERABLE_VAULT
        filename = "vulnerable_vault.rs"
        item, = [f for f in audit_anchor_source(source, filename)["findings"]
                 if f["rule_id"] == "SOL-002" and f["line"] == 48]
        patch = suggest_patch(source, item)
        lines = source.split("\n")
        lines[patch["start_line"] - 1:patch["end_line"]] = patch["patched_lines"]
        saved = "\n".join(lines)
        proof = json.loads((EVIDENCE / "vscode-quick-fix.json").read_text())["close_vault"]
        after = audit_anchor_source(saved, filename)["findings"]
        self.assertEqual(proof["diagnostics_after"], len(after))
        self.assertFalse(any("CloseVault.vault" in f["title"] and f["rule_id"] == "SOL-002" for f in after))
        self.assertEqual({b["anchor_lang"] for b in proof["builds"]}, {"0.31.1", "0.32.1"})
        for build in proof["builds"]:
            self.assertEqual(build["exit_code"], 0)
            self.assertEqual(build["source_sha256"], sha256(saved.encode()).hexdigest())
        for name in ("vscode-authority-1440x900.png", "vscode-close-1440x900.png"):
            _assert_png_1440x900(self, name, proof["screenshots"][name])
