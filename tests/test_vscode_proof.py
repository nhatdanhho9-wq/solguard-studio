"""Keep the saved VS Code edit, local Anchor builds and screenshots in sync."""
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import struct
import subprocess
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
    "vscode-gpu-1440x900.png": "37dc982783ef4461e6df4b6efe43f7f028b47488c6148eb485a8efba0121ddc7",
}
STALE_LOCAL_GPU_LABEL_PNG_SHA256 = "73753f90062e6b6ade7b31a636c936bbc518f56b1bd5664d04c3ba6e2c788020"
OFFLINE_GPU_PNG_SHA256 = "220244a60eb527b0053e37eea9ed9cce3a6d310b72f03728ba686be7f06899d6"
VALID_GPU_VERDICTS = frozenset({"TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"})
VALID_GPU_SCOPES = frozenset({"full_file", "nearby_lines"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PROSE_PREFIX_RE = re.compile(r"^(?:Use|Add|Ensure|Replace|Set|Verify|Check|Upgrade)\b", re.I)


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
        expected_shots = {"vscode-gpu-1440x900.png", "vscode-gpu-confirm-1440x900.png"}
        case.assertEqual(set(gpu.get("screenshots") or {}), expected_shots)
        case.assertFalse(
            (evidence_dir / "vscode-gpu-offline-1440x900.png").exists(),
            "Verified live GPU proof must remove vscode-gpu-offline-1440x900.png",
        )
        digest = gpu["screenshots"]["vscode-gpu-1440x900.png"]
        confirm_digest = gpu["screenshots"]["vscode-gpu-confirm-1440x900.png"]
        case.assertNotEqual(
            confirm_digest,
            digest,
            "vscode-gpu-confirm-1440x900.png must be distinct from post-send vscode-gpu-1440x900.png",
        )
        for shot_name, shot_digest in (
            ("vscode-gpu-1440x900.png", digest),
            ("vscode-gpu-confirm-1440x900.png", confirm_digest),
        ):
            case.assertNotEqual(
                shot_digest,
                OFFLINE_GPU_PNG_SHA256,
                f"Offline GPU toast PNG cannot be promoted as {shot_name}",
            )
            case.assertNotEqual(
                shot_digest,
                STALE_VSCODE_SHA256["vscode-gpu-1440x900.png"],
                f"Stale raw-Markdown Untitled-2 GPU PNG cannot be promoted as {shot_name}",
            )
            case.assertNotEqual(
                shot_digest,
                STALE_LOCAL_GPU_LABEL_PNG_SHA256,
                f"Stale 'Local GPU AI Triage' PNG cannot be promoted as {shot_name}",
            )
        case.assertIs(gpu.get("rendered_in_webview"), True, "Verified GPU proof must render in a VS Code Webview panel")
        case.assertIs(gpu.get("destination_disclosed"), True, "Verified GPU proof must verify pre-send destination disclosure")
        case.assertIn(gpu.get("data_scope"), VALID_GPU_SCOPES, f"Invalid GPU data_scope: {gpu.get('data_scope')!r}")
        rust_block = gpu.get("rust_block")
        case.assertIsInstance(rust_block, str)
        case.assertTrue(bool(rust_block.strip()), "Verified GPU proof must record the rendered Rust code block")
        case.assertNotIn("`", rust_block, "GPU Rust code block must not contain Markdown backticks")
        case.assertIsNone(PROSE_PREFIX_RE.match(rust_block.strip()), f"GPU Rust block starts with prose: {rust_block!r}")
        case.assertIn("ProgramError::ArithmeticOverflow", rust_block)
        _assert_png_1440x900(case, "vscode-gpu-confirm-1440x900.png", confirm_digest, evidence_dir=evidence_dir)
        _assert_png_1440x900(case, "vscode-gpu-1440x900.png", digest, evidence_dir=evidence_dir)
        return

    case.fail(f"Unexpected gpu_triage.status: {status!r}")


def _validate_unsaved_edit(
    case: unittest.TestCase,
    unsaved: dict,
    expected_vsix_sha: str,
    evidence_dir: Path = EVIDENCE,
) -> None:
    case.assertIsInstance(unsaved, dict, "Missing unsaved_edit proof block")
    case.assertEqual(unsaved.get("status"), "verified")
    case.assertEqual(unsaved.get("rule_id"), "SOL-003")
    case.assertEqual(unsaved.get("file"), "vulnerable_vault.rs")
    case.assertEqual(unsaved.get("line"), 14)
    case.assertIs(unsaved.get("stale_quick_fix_disabled"), True)
    case.assertIs(unsaved.get("reaudit_offered"), True)
    case.assertEqual(unsaved.get("vsix_sha256"), expected_vsix_sha)
    utc = unsaved.get("utc")
    case.assertIsInstance(utc, str)
    case.assertTrue(bool(utc.strip()))
    case.assertEqual(
        set(unsaved.get("screenshots") or {}),
        {"vscode-quick-fix-unsaved-1440x900.png"},
        "unsaved_edit must capture vscode-quick-fix-unsaved-1440x900.png",
    )
    _assert_png_1440x900(
        case,
        "vscode-quick-fix-unsaved-1440x900.png",
        unsaved["screenshots"]["vscode-quick-fix-unsaved-1440x900.png"],
        evidence_dir=evidence_dir,
    )


def _validate_file_review(
    case: unittest.TestCase,
    review: dict,
    expected_vsix_sha: str,
    evidence_dir: Path = EVIDENCE,
) -> None:
    case.assertIsInstance(review, dict, "Missing file_review proof block")
    case.assertEqual(review.get("status"), "verified")
    case.assertEqual(review.get("file"), "review_scope.rs")
    case.assertIs(review.get("problems_warning_visible"), True)
    case.assertIs(review.get("clean_or_100_absent"), True)
    case.assertEqual(review.get("vsix_sha256"), expected_vsix_sha)
    utc = review.get("utc")
    case.assertIsInstance(utc, str)
    case.assertTrue(bool(utc.strip()))
    status_bar = review.get("status_bar_text")
    case.assertIsInstance(status_bar, str)
    case.assertIn("SolGuard: Review", status_bar)
    case.assertNotIn("Clean", status_bar)
    case.assertNotIn("100/100", status_bar)
    diag = review.get("diagnostic_text")
    case.assertIsInstance(diag, str)
    case.assertIn("[REVIEW]", diag)
    case.assertTrue("SOL-REVIEW" in diag or "SOL-PARSE" in diag, f"Missing review diagnostic code: {diag!r}")
    case.assertEqual(
        set(review.get("screenshots") or {}),
        {"vscode-file-review-1440x900.png"},
        "file_review must capture vscode-file-review-1440x900.png",
    )
    _assert_png_1440x900(
        case,
        "vscode-file-review-1440x900.png",
        review["screenshots"]["vscode-file-review-1440x900.png"],
        evidence_dir=evidence_dir,
    )


def _validate_workspace_review(
    case: unittest.TestCase,
    ws_review: dict,
    expected_vsix_sha: str,
    evidence_dir: Path = EVIDENCE,
) -> None:
    case.assertIsInstance(ws_review, dict, "Missing workspace_review proof block")
    case.assertEqual(ws_review.get("status"), "verified")
    case.assertEqual(ws_review.get("file"), "review_scope.rs")
    case.assertIs(ws_review.get("notification_visible"), True)
    case.assertIs(ws_review.get("problems_warning_visible"), True)
    case.assertIs(ws_review.get("clean_or_100_absent"), True)
    case.assertEqual(ws_review.get("vsix_sha256"), expected_vsix_sha)
    utc = ws_review.get("utc")
    case.assertIsInstance(utc, str)
    case.assertTrue(bool(utc.strip()))
    status_bar = ws_review.get("status_bar_text")
    case.assertIsInstance(status_bar, str)
    case.assertIn("SolGuard Workspace: Review", status_bar)
    case.assertNotIn("Clean", status_bar)
    case.assertNotIn("100/100", status_bar)
    toast = ws_review.get("notification_text")
    case.assertIsInstance(toast, str)
    case.assertIn("SolGuard Workspace REVIEW", toast)
    case.assertNotIn("100/100", toast)
    case.assertEqual(
        set(ws_review.get("screenshots") or {}),
        {"vscode-workspace-review-1440x900.png"},
        "workspace_review must capture vscode-workspace-review-1440x900.png",
    )
    _assert_png_1440x900(
        case,
        "vscode-workspace-review-1440x900.png",
        ws_review["screenshots"]["vscode-workspace-review-1440x900.png"],
        evidence_dir=evidence_dir,
    )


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

        vsix_sha = sha256(VSIX.read_bytes()).hexdigest()
        # The offline suite cannot produce a fresh RTX verdict. Pin every byte
        # of the archived observation, including its original VSIX and PNG hashes.
        gpu = proof["gpu_triage"]
        if gpu.get("vsix_sha256") != vsix_sha:
            self.assertEqual(proof.get("archived_capture", {}).get("vsix_sha256"),
                             "299396794e7cc41df5259c3d6dd8208b9980f6e8ada53e7e70f22421e5e02350")
            self.assertEqual(sha256(json.dumps(gpu, sort_keys=True).encode()).hexdigest(),
                             "54e7b958c3f326e4319525dd990bace39e04cdf1d33fd555decac46b407dd9d2")
            _validate_gpu_triage(self, gpu, proof["archived_capture"]["vsix_sha256"])
        else:
            _validate_gpu_triage(self, gpu, vsix_sha)
        _validate_unsaved_edit(self, proof.get("unsaved_edit") or {}, vsix_sha)
        _validate_file_review(self, proof.get("file_review") or {}, vsix_sha)
        _validate_workspace_review(self, proof.get("workspace_review") or {}, vsix_sha)

        tracked = (
            set(proof["screenshots"])
            | set(preview["screenshots"])
            | set(proof["gpu_triage"]["screenshots"])
            | set((proof.get("unsaved_edit") or {}).get("screenshots") or {})
            | set((proof.get("file_review") or {}).get("screenshots") or {})
            | set((proof.get("workspace_review") or {}).get("screenshots") or {})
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
        confirm_png = PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1440, 900) + b"\x01" * 16
        live_digest = sha256(minimal_png).hexdigest()
        confirm_digest = sha256(confirm_png).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "vscode-gpu-1440x900.png").write_bytes(minimal_png)
            (ev / "vscode-gpu-confirm-1440x900.png").write_bytes(confirm_png)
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
                "rendered_in_webview": True,
                "destination_disclosed": True,
                "data_scope": "full_file",
                "rust_block": "vault.balance = vault.balance.checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;",
                "screenshots": {
                    "vscode-gpu-confirm-1440x900.png": confirm_digest,
                    "vscode-gpu-1440x900.png": live_digest,
                },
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
                ("raw_untitled_markdown", {"rendered_in_webview": False}),
                ("missing_destination_disclosed", {"destination_disclosed": False}),
                ("invalid_data_scope", {"data_scope": "unknown"}),
                ("prose_in_rust_block", {"rust_block": "Use `.checked_sub(amount)` in `Cargo.toml`."}),
                ("backtick_in_rust_block", {"rust_block": "vault.balance = `vault.balance.checked_sub(amount)`"}),
                ("missing_gpu_confirm_png", {"screenshots": {"vscode-gpu-1440x900.png": live_digest}}),
                (
                    "duplicate_gpu_confirm_png",
                    {"screenshots": {"vscode-gpu-confirm-1440x900.png": live_digest, "vscode-gpu-1440x900.png": live_digest}},
                ),
                (
                    "stale_untitled2_png",
                    {"screenshots": {"vscode-gpu-confirm-1440x900.png": confirm_digest, "vscode-gpu-1440x900.png": STALE_VSCODE_SHA256["vscode-gpu-1440x900.png"]}},
                ),
                (
                    "stale_local_label_png",
                    {"screenshots": {"vscode-gpu-confirm-1440x900.png": confirm_digest, "vscode-gpu-1440x900.png": STALE_LOCAL_GPU_LABEL_PNG_SHA256}},
                ),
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
                    dict(
                        base,
                        screenshots={
                            "vscode-gpu-confirm-1440x900.png": confirm_digest,
                            "vscode-gpu-1440x900.png": OFFLINE_GPU_PNG_SHA256,
                        },
                    ),
                    vsix_sha,
                    evidence_dir=ev,
                )

            # Reject leaving vscode-gpu-offline-1440x900.png behind after live promotion.
            (ev / "vscode-gpu-offline-1440x900.png").touch()
            with self.assertRaisesRegex(AssertionError, "must remove vscode-gpu-offline"):
                _validate_gpu_triage(self, base, vsix_sha, evidence_dir=ev)

    def test_unsaved_edit_schema_rejects_missing_or_forged_entries(self):
        vsix_sha = sha256(VSIX.read_bytes()).hexdigest()
        unsaved_png = PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1440, 900) + b"\x02" * 16
        unsaved_digest = sha256(unsaved_png).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "vscode-quick-fix-unsaved-1440x900.png").write_bytes(unsaved_png)
            base = {
                "utc": "2027-01-02T07:40:00+00:00",
                "status": "verified",
                "rule_id": "SOL-003",
                "file": "vulnerable_vault.rs",
                "line": 14,
                "stale_quick_fix_disabled": True,
                "reaudit_offered": True,
                "vsix_sha256": vsix_sha,
                "screenshots": {"vscode-quick-fix-unsaved-1440x900.png": unsaved_digest},
            }
            _validate_unsaved_edit(self, base, vsix_sha, evidence_dir=ev)
            for label, patch_fields in (
                ("missing_png_key", {"screenshots": {}}),
                ("stale_fix_still_enabled", {"stale_quick_fix_disabled": False}),
                ("reaudit_not_offered", {"reaudit_offered": False}),
                ("wrong_vsix_sha", {"vsix_sha256": "0" * 64}),
                ("bad_status", {"status": "unverified"}),
                ("wrong_sha", {"screenshots": {"vscode-quick-fix-unsaved-1440x900.png": "f" * 64}}),
            ):
                with self.subTest(case=label):
                    with self.assertRaises(AssertionError):
                        _validate_unsaved_edit(self, dict(base, **patch_fields), vsix_sha, evidence_dir=ev)
            (ev / "vscode-quick-fix-unsaved-1440x900.png").unlink()
            with self.assertRaises(AssertionError):
                _validate_unsaved_edit(self, base, vsix_sha, evidence_dir=ev)

    def test_review_proof_schemas_reject_missing_forged_or_clean_entries(self):
        vsix_sha = sha256(VSIX.read_bytes()).hexdigest()
        file_png = PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1440, 900) + b"\x03" * 16
        ws_png = PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1440, 900) + b"\x04" * 16
        file_digest = sha256(file_png).hexdigest()
        ws_digest = sha256(ws_png).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            ev = Path(tmp)
            (ev / "vscode-file-review-1440x900.png").write_bytes(file_png)
            (ev / "vscode-workspace-review-1440x900.png").write_bytes(ws_png)
            base_file = {
                "utc": "2027-01-02T08:33:10+00:00",
                "file": "review_scope.rs",
                "status": "verified",
                "status_bar_text": "SolGuard: Review · scope unconfirmed",
                "diagnostic_text": "[REVIEW] review_scope.rs — Rust scope could not be confirmed SolGuard(SOL-REVIEW)",
                "problems_warning_visible": True,
                "clean_or_100_absent": True,
                "vsix_sha256": vsix_sha,
                "screenshots": {"vscode-file-review-1440x900.png": file_digest},
            }
            base_ws = {
                "utc": "2027-01-02T08:33:12+00:00",
                "file": "review_scope.rs",
                "status": "verified",
                "status_bar_text": "SolGuard Workspace: Review (12 issue(s) · scope unconfirmed)",
                "notification_visible": True,
                "notification_text": "SolGuard Workspace REVIEW (2 Rust file(s), 12 finding(s)): REVIEW — review_scope.rs",
                "problems_warning_visible": True,
                "clean_or_100_absent": True,
                "vsix_sha256": vsix_sha,
                "screenshots": {"vscode-workspace-review-1440x900.png": ws_digest},
            }
            _validate_file_review(self, base_file, vsix_sha, evidence_dir=ev)
            _validate_workspace_review(self, base_ws, vsix_sha, evidence_dir=ev)

            for label, patch_fields in (
                ("missing_png_key", {"screenshots": {}}),
                ("clean_status_bar", {"status_bar_text": "SolGuard: 100/100 (A+) · Clean"}),
                ("review_plus_100", {"status_bar_text": "SolGuard: Review · 100/100"}),
                ("missing_problems_warning", {"problems_warning_visible": False}),
                ("missing_review_tag", {"diagnostic_text": "SOL-REVIEW without prefix"}),
                ("missing_diag_code", {"diagnostic_text": "[REVIEW] missing code"}),
                ("wrong_vsix_sha", {"vsix_sha256": "0" * 64}),
                ("wrong_png_sha", {"screenshots": {"vscode-file-review-1440x900.png": "e" * 64}}),
            ):
                with self.subTest(section="file_review", case=label):
                    with self.assertRaises(AssertionError):
                        _validate_file_review(self, dict(base_file, **patch_fields), vsix_sha, evidence_dir=ev)

            for label, patch_fields in (
                ("missing_png_key", {"screenshots": {}}),
                ("clean_workspace_status", {"status_bar_text": "SolGuard Workspace: 100/100 (Clean)"}),
                ("notification_hidden", {"notification_visible": False}),
                ("wrong_toast_text", {"notification_text": "SolGuard scanned 2 Rust files: score 100/100"}),
                ("missing_problems_warning", {"problems_warning_visible": False}),
                ("wrong_vsix_sha", {"vsix_sha256": "0" * 64}),
                ("wrong_png_sha", {"screenshots": {"vscode-workspace-review-1440x900.png": "f" * 64}}),
            ):
                with self.subTest(section="workspace_review", case=label):
                    with self.assertRaises(AssertionError):
                        _validate_workspace_review(self, dict(base_ws, **patch_fields), vsix_sha, evidence_dir=ev)

            (ev / "vscode-file-review-1440x900.png").unlink()
            with self.assertRaises(AssertionError):
                _validate_file_review(self, base_file, vsix_sha, evidence_dir=ev)
            (ev / "vscode-workspace-review-1440x900.png").unlink()
            with self.assertRaises(AssertionError):
                _validate_workspace_review(self, base_ws, vsix_sha, evidence_dir=ev)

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

    def test_packaged_vsix_gpu_markdown_and_rust_block_stay_compilable(self):
        source = SAMPLE_VULNERABLE_VAULT
        finding, = [
            f for f in audit_anchor_source(source, "vulnerable_vault.rs")["findings"]
            if f["rule_id"] == "SOL-003" and f["line"] == 14
        ]
        finding = dict(finding, patch=suggest_patch(source, finding))
        expected_rust = finding["patch"]["patched_lines"][0].strip()
        proof = json.loads((EVIDENCE / "vscode-quick-fix.json").read_text())
        self.assertEqual(proof["gpu_triage"]["rust_block"], expected_rust)
        self.assertEqual(proof["saved_line_14"].strip(), expected_rust)

        live_prose = (
            "Use `.checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?` "
            "and set `overflow-checks = true` in `Cargo.toml`."
        )
        payload = {
            "ok": True,
            "triage_verdict": "TRUE_POSITIVE",
            "confidence": 0.9,
            "model": "Qwen/Qwen2.5-Coder-3B-Instruct",
            "latency_ms": 9306.9,
            "cost_usd": 0.0,
            "deterministic_engine_untouched": True,
            "gpu": {"gpu_name": "NVIDIA GeForce RTX 3060"},
            "risk_summary": "Unchecked arithmetic on `balance` can wrap to `u64::MAX`.",
            "exploit_path_steps": ["Attacker withdraws more than vault.balance."],
            "recommended_rust_fix": live_prose,
            "fix_explanation": "Checked subtraction halts on underflow.",
            "disclaimer": "Opt-in local RTX 3060 AI explanation layer ($0 API cost). Core SolGuard findings remain 100% deterministic.",
        }
        with tempfile.TemporaryDirectory() as tmp:
            with ZipFile(VSIX) as archive:
                archive.extractall(tmp)
            ext_js = Path(tmp) / "extension/out/extension.js"
            script = r"""
const Module = require('module');
const origLoad = Module._load;
Module._load = function (req) {
  if (req === 'vscode') return { CodeActionKind: { QuickFix: { value: 'quickfix' } } };
  return origLoad.apply(this, arguments);
};
const ext = require(process.argv[1]);
const finding = JSON.parse(process.argv[2]);
const payload = JSON.parse(process.argv[3]);
const md = ext.formatGpuTriageMarkdown(finding, payload);
const html = ext.renderGpuTriageHtml(finding, payload);
const remoteUrl = 'https://solguard.dtmino.com/api/gpu-triage';
const remoteMd = ext.formatGpuTriageMarkdown(finding, payload, remoteUrl);
const remoteHtml = ext.renderGpuTriageHtml(finding, payload, remoteUrl);
const offline = ext.formatGpuOfflineMessage('http://127.0.0.1:8100', new Error('connect ECONNREFUSED 127.0.0.1:8100'));
const remoteOffline = ext.formatGpuOfflineMessage(remoteUrl, new Error('connect ECONNREFUSED'));
console.log(JSON.stringify({ md, html, remoteMd, remoteHtml, offline, remoteOffline }));
"""
            res = subprocess.run(
                ["node", "-e", script, str(ext_js), json.dumps(finding), json.dumps(payload)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            out = json.loads(res.stdout)
            md = out["md"]
            html = out["html"]
            remote_md = out["remoteMd"]
            remote_html = out["remoteHtml"]
            offline = out["offline"]
            remote_offline = out["remoteOffline"]

            fence = re.search(r"```rust\n([\s\S]*?)\n```", md)
            self.assertIsNotNone(fence, f"Missing ```rust block in Markdown:\n{md}")
            fenced_rust = fence.group(1)
            self.assertEqual(fenced_rust, expected_rust)
            self.assertNotIn("`", fenced_rust)
            self.assertIsNone(PROSE_PREFIX_RE.match(fenced_rust))
            self.assertIn(f"## AI Fix Guidance\n{live_prose}", md)

            self.assertIn(f'<pre class="rust-code" data-lang="rust"><code>{expected_rust}</code></pre>', html)
            self.assertNotIn("Untitled-", html)
            self.assertNotIn("`balance`", html)
            self.assertIn("<code>balance</code>", html)
            self.assertIn("service is offline", offline)
            self.assertNotIn("ECONNREFUSED", offline)

            # Remote Studio URL must disclose destination & full file scope and never say Local GPU.
            self.assertIn("SolGuard Remote Server GPU AI Triage", remote_html)
            self.assertIn("solguard.dtmino.com/api/gpu-triage", remote_html)
            self.assertIn("Full audited file", remote_html)
            self.assertNotIn("Local GPU", remote_html)
            self.assertNotIn("local RTX 3060", remote_html)
            self.assertIn("SolGuard Remote Server GPU AI Triage", remote_md)
            self.assertNotIn("Local GPU", remote_md)
            self.assertIn("SolGuard Remote GPU Triage unavailable", remote_offline)
            self.assertNotIn("Local GPU", remote_offline)
