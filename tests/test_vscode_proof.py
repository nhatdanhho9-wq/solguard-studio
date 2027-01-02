"""Keep the saved VS Code edit, local Anchor builds and screenshots in sync."""
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import struct
import tempfile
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
OFFLINE_GPU_PNG_SHA256 = "220244a60eb527b0053e37eea9ed9cce3a6d310b72f03728ba686be7f06899d6"
VALID_GPU_VERDICTS = frozenset({"TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _assert_png_1440x900(
    case: unittest.TestCase,
    name: str,
    expected_digest: str,
    evidence_dir: Path = EVIDENCE,
) -> None:
    path = evidence_dir / name
    case.assertTrue(path.is_file(), f"Missing VS Code proof screenshot: {name}")
    data = path.read_bytes()
    case.assertTrue(data.startswith(PNG_SIGNATURE), f"Invalid PNG header: {name}")
    width, height = struct.unpack(">II", data[16:24])
    case.assertEqual((width, height), (1440, 900), f"Unexpected PNG size for {name}")
    case.assertEqual(sha256(data).hexdigest(), expected_digest, f"SHA-256 mismatch for {name}")


def _validate_gpu_triage(
    case: unittest.TestCase,
    gpu: dict,
    expected_vsix_sha: str,
    evidence_dir: Path = EVIDENCE,
) -> None:
    case.assertEqual(gpu.get("rule_id"), "SOL-003")
    status = gpu.get("status")
    if status == "offline":
        case.assertIs(gpu.get("verified"), False)
        case.assertEqual(set(gpu.get("screenshots") or {}), {"vscode-gpu-offline-1440x900.png"})
        case.assertFalse(
            (evidence_dir / "vscode-gpu-1440x900.png").exists(),
            "Offline GPU proof must not publish vscode-gpu-1440x900.png",
        )
        _assert_png_1440x900(
            case,
            "vscode-gpu-offline-1440x900.png",
            gpu["screenshots"]["vscode-gpu-offline-1440x900.png"],
            evidence_dir=evidence_dir,
        )
        return

    if status == "verified":
        case.assertIs(gpu.get("verified"), True)
        case.assertEqual(gpu.get("file"), "vulnerable_vault.rs")
        case.assertEqual(gpu.get("line"), 14)
        case.assertEqual(gpu.get("vsix_sha256"), expected_vsix_sha)
        gpu_name = gpu.get("gpu_name")
        case.assertIsInstance(gpu_name, str)
        case.assertIn("RTX 3060", gpu_name)
        model = gpu.get("model")
        case.assertIsInstance(model, str)
        case.assertTrue(model.strip() and model.strip() != "local-gpu", f"Invalid live GPU model: {model!r}")
        case.assertIn(gpu.get("triage_verdict"), VALID_GPU_VERDICTS)
        latency = gpu.get("latency_ms")
        case.assertIn(type(latency), (int, float), f"Invalid latency_ms type: {type(latency)!r}")
        case.assertTrue(math.isfinite(latency) and latency > 0, f"Invalid latency_ms: {latency!r}")
        cost = gpu.get("cost_usd")
        case.assertIn(type(cost), (int, float), f"Invalid cost_usd type: {type(cost)!r}")
        case.assertEqual(cost, 0, f"Live GPU triage must stay $0 cost, got {cost!r}")
        case.assertIs(gpu.get("deterministic_engine_untouched"), True)
        case.assertNotIn("endpoint", gpu, "Verified GPU proof must not embed internal endpoints")
        response_sha = gpu.get("response_sha256")
        case.assertIsInstance(response_sha, str)
        case.assertRegex(response_sha, HEX64_RE)
        utc = gpu.get("utc")
        case.assertIsInstance(utc, str)
        case.assertTrue(bool(utc.strip()))
        case.assertEqual(set(gpu.get("screenshots") or {}), {"vscode-gpu-1440x900.png"})
        case.assertFalse(
            (evidence_dir / "vscode-gpu-offline-1440x900.png").exists(),
            "Verified live GPU proof must remove vscode-gpu-offline-1440x900.png",
        )
        digest = gpu["screenshots"]["vscode-gpu-1440x900.png"]
        case.assertNotEqual(
            digest,
            OFFLINE_GPU_PNG_SHA256,
            "Offline GPU toast PNG cannot be promoted as vscode-gpu-1440x900.png",
        )
        _assert_png_1440x900(case, "vscode-gpu-1440x900.png", digest, evidence_dir=evidence_dir)
        return

    case.fail(f"Unexpected gpu_triage.status: {status!r}")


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

        _validate_gpu_triage(self, proof["gpu_triage"], sha256(VSIX.read_bytes()).hexdigest())

        tracked = (
            set(proof["screenshots"])
            | set(preview["screenshots"])
            | set(proof["gpu_triage"]["screenshots"])
            | set(proof["close_vault"]["screenshots"])
        )
        on_disk = {p.name for p in EVIDENCE.glob("vscode-*.png")}
        self.assertEqual(on_disk, tracked)
        # A menu, a preview and a triage result must be distinct captures.
        captures = {}
        for name in sorted(tracked):
            png = (EVIDENCE / name).read_bytes()
            self.assertTrue(png.endswith(b"\x00\x00\x00\x00IEND\xaeB\x60\x82"), f"Truncated PNG: {name}")
            digest = sha256(png).hexdigest()
            self.assertNotIn(digest, captures, f"{name} reuses {captures.get(digest)}")
            captures[digest] = name

    def test_verified_gpu_triage_schema_rejects_forged_or_incomplete_entries(self):
        vsix_sha = sha256(VSIX.read_bytes()).hexdigest()
        minimal_png = PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1440, 900) + b"\x00" * 16
        live_digest = sha256(minimal_png).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "vscode-gpu-1440x900.png").write_bytes(minimal_png)
            base = {
                "utc": "2027-01-02T03:00:00+00:00",
                "status": "verified",
                "verified": True,
                "gpu_name": "NVIDIA GeForce RTX 3060",
                "rule_id": "SOL-003",
                "file": "vulnerable_vault.rs",
                "line": 14,
                "vsix_sha256": vsix_sha,
                "triage_verdict": "TRUE_POSITIVE",
                "model": "Qwen/Qwen2.5-Coder-3B-Instruct",
                "latency_ms": 420.5,
                "cost_usd": 0,
                "deterministic_engine_untouched": True,
                "response_sha256": "a" * 64,
                "screenshots": {"vscode-gpu-1440x900.png": live_digest},
            }
            _validate_gpu_triage(self, base, vsix_sha, evidence_dir=ev)

            mutations = [
                ("non_rtx_gpu", {"gpu_name": "CPU Fallback"}),
                ("placeholder_model", {"model": "local-gpu"}),
                ("invalid_verdict", {"triage_verdict": "SAFE"}),
                ("zero_latency", {"latency_ms": 0}),
                ("bool_latency", {"latency_ms": True}),
                ("nonzero_cost", {"cost_usd": 0.01}),
                ("bool_cost", {"cost_usd": False}),
                ("engine_mutated", {"deterministic_engine_untouched": False}),
                ("leaked_endpoint", {"endpoint": "http://127.0.0.1:8100"}),
                ("bad_response_sha", {"response_sha256": "not-a-sha"}),
                ("wrong_vsix_sha", {"vsix_sha256": "0" * 64}),
                ("verified_false", {"verified": False}),
            ]
            for label, patch_fields in mutations:
                with self.subTest(case=label):
                    bad = dict(base, **patch_fields)
                    with self.assertRaises(AssertionError):
                        _validate_gpu_triage(self, bad, vsix_sha, evidence_dir=ev)

            # Promotion deletes the original toast. Exercise the pinned digest
            # even in a checkout containing only the verified screenshot.
            with self.assertRaisesRegex(AssertionError, "Offline GPU toast PNG"):
                _validate_gpu_triage(
                    self,
                    dict(base, screenshots={"vscode-gpu-1440x900.png": OFFLINE_GPU_PNG_SHA256}),
                    vsix_sha,
                    evidence_dir=ev,
                )

            # Reject leaving vscode-gpu-offline-1440x900.png behind after live promotion.
            (ev / "vscode-gpu-offline-1440x900.png").touch()
            with self.assertRaisesRegex(AssertionError, "must remove vscode-gpu-offline"):
                _validate_gpu_triage(self, base, vsix_sha, evidence_dir=ev)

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
