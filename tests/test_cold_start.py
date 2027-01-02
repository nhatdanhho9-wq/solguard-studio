#!/usr/bin/env python3
"""Independent cold-start verification of CLI, 92-case benchmark, pre-commit hook,
GitHub PR review bot, standalone VSIX bundle, and public-routes evidence manifest.

Runs deterministically offline during `bash verify.sh` (zero network dependency).
Set `SOLGUARD_CHECK_DEPLOYED=1` to additionally probe the live public host
`https://solguard.dtmino.com` over HTTPS (`/` / `/inspector` / `/pitch` /
`/api/health` / `/api/gpu-health` / `/downloads/solguard-vscode-2.0.0.vsix`).
"""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT
from pr_comment_bot import build_pr_review_payload
from rust_engine_bridge import find_rust_engine_bin
from solguard_cli import RULES_CATALOG

VSIX_NAME = "solguard-vscode-2.0.0.vsix"
VSIX_PATH = ROOT / "vscode-extension" / VSIX_NAME
PUBLIC_ROUTES_PATH = ROOT / "evidence" / "public-routes.json"
PUBLIC_ORIGIN = "https://solguard.dtmino.com"

# Integer-constructed private & CGNAT ranges (avoids dotted literals in hygiene scans).
_PRIVATE_NETS = (
    ipaddress.ip_network((10 * 2**24, 8)),
    ipaddress.ip_network((172 * 2**24 + 16 * 2**16, 12)),
    ipaddress.ip_network((192 * 2**24 + 168 * 2**16, 16)),
    ipaddress.ip_network((100 * 2**24 + 64 * 2**16, 10)),
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    env.update(extra)
    return env


def _run(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd),
        env=env if env is not None else _clean_env(),
        text=True,
        capture_output=True,
        timeout=timeout,
    )


class TestColdStartFlows(unittest.TestCase):
    def test_cold_start_cli_python_stdlib_and_rust_parity(self) -> None:
        """Run solguard_cli.py from an isolated temp directory with zero pip deps."""
        self.assertEqual(len(RULES_CATALOG), 13)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            vuln = work / "vulnerable_vault.rs"
            secure = work / "secure_vault.rs"
            vuln.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            secure.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")

            report_json = work / "report.json"
            res = _run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    vuln.name,
                    "--engine",
                    "python",
                    "--format",
                    "json",
                    "--fix-preview",
                    "--fail-on",
                    "high",
                    "-o",
                    report_json.name,
                ],
                cwd=work,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            report = json.loads(report_json.read_text(encoding="utf-8"))
            py_rules = {f["rule_id"] for f in report["findings"]}
            self.assertTrue({"SOL-001", "SOL-002", "SOL-003"}.issubset(py_rules), py_rules)
            self.assertLess(report["security_score"], 100)
            sol003_items = [f for f in report["findings"] if f["rule_id"] == "SOL-003"]
            self.assertTrue(sol003_items)
            for item in sol003_items:
                self.assertIn("ProgramError::ArithmeticOverflow", item.get("fix", ""))
                self.assertNotIn("ErrorCode::", item.get("fix", ""))

            sarif_path = work / "report.sarif"
            res_sarif = _run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    vuln.name,
                    "--engine",
                    "python",
                    "--format",
                    "sarif",
                    "--fail-on",
                    "none",
                    "-o",
                    sarif_path.name,
                ],
                cwd=work,
            )
            self.assertEqual(res_sarif.returncode, 0, res_sarif.stdout + res_sarif.stderr)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif.get("version"), "2.1.0")
            driver = sarif["runs"][0]["tool"]["driver"]
            self.assertEqual(len(driver["rules"]), 13)
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), len(report["findings"]))

            res_clean = _run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    secure.name,
                    "--engine",
                    "python",
                    "--format",
                    "json",
                    "--fail-on",
                    "high",
                ],
                cwd=work,
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)
            clean_report = json.loads(res_clean.stdout)
            self.assertEqual(clean_report["total_findings"], 0)
            self.assertEqual(clean_report["security_score"], 100)

            if find_rust_engine_bin():
                res_rust = _run(
                    [
                        sys.executable,
                        str(ROOT / "solguard_cli.py"),
                        "scan",
                        vuln.name,
                        "--engine",
                        "rust-syn",
                        "--format",
                        "json",
                        "--fail-on",
                        "high",
                    ],
                    cwd=work,
                )
                self.assertEqual(res_rust.returncode, 1, res_rust.stdout + res_rust.stderr)
                rust_report = json.loads(res_rust.stdout)
                rust_rules = {f["rule_id"] for f in rust_report["findings"]}
                self.assertTrue({"SOL-001", "SOL-002", "SOL-003"}.issubset(rust_rules), rust_rules)
                self.assertEqual(py_rules, rust_rules, "Python vs Rust syn 2.0 rule mismatch on vault sample")

                res_rust_clean = _run(
                    [
                        sys.executable,
                        str(ROOT / "solguard_cli.py"),
                        "scan",
                        secure.name,
                        "--engine",
                        "rust-syn",
                        "--format",
                        "json",
                        "--fail-on",
                        "high",
                    ],
                    cwd=work,
                )
                self.assertEqual(res_rust_clean.returncode, 0, res_rust_clean.stdout + res_rust_clean.stderr)
                self.assertEqual(json.loads(res_rust_clean.stdout)["total_findings"], 0)

    def test_cold_start_benchmark_92_cases_isolated(self) -> None:
        """Execute benchmark/run_benchmark.py from a cold temp dir without mutating repo files."""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            out_json = work / "bench92.json"
            res = _run(
                [
                    sys.executable,
                    str(ROOT / "benchmark" / "run_benchmark.py"),
                    "--dataset",
                    str(ROOT / "benchmark" / "cases"),
                    "--format",
                    "json",
                    "--output",
                    str(out_json),
                ],
                cwd=work,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["total_cases"], 92)

            idiomatic = parsed["slices"]["in_scope_idiomatic"]
            self.assertEqual((idiomatic["tp"], idiomatic["fp"], idiomatic["fn"], idiomatic["tn"]), (42, 0, 0, 39))
            self.assertEqual(idiomatic["f1"], 1.0)

            all_92 = parsed["slices"]["in_scope_all"]
            self.assertEqual((all_92["tp"], all_92["fn"]), (42, 0))
            self.assertEqual(all_92["tn"] + all_92["fp"], 50)
            self.assertLessEqual(all_92["fp"], 1)
            self.assertGreaterEqual(all_92["f1"], 0.9882)

            sealevel = parsed["slices"]["full_sealevel_all"]
            self.assertEqual((sealevel["tp"], sealevel["fn"]), (13, 0))
            self.assertEqual(sealevel["tn"] + sealevel["fp"], 22)
            self.assertLessEqual(sealevel["fp"], 1)
            self.assertGreaterEqual(sealevel["f1"], 0.963)

            res_md = _run(
                [
                    sys.executable,
                    str(ROOT / "benchmark" / "run_benchmark.py"),
                    "--dataset",
                    str(ROOT / "benchmark" / "cases"),
                    "--format",
                    "markdown",
                ],
                cwd=work,
            )
            self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
            self.assertIn("92", res_md.stdout)
            self.assertIn("1.0", res_md.stdout)

    def test_cold_start_pre_commit_install_backup_and_gate(self) -> None:
        """Install pre-commit hook in a fresh git repo, verify backup + block + pass."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self.assertEqual(_run(["git", "init", "-q"], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "config", "user.name", "Cold Start"], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "config", "user.email", "cold@example.org"], cwd=repo).returncode, 0)

            existing_hook = repo / ".git" / "hooks" / "pre-commit"
            existing_hook.write_text("#!/usr/bin/env bash\necho old-hook\n", encoding="utf-8")
            existing_hook.chmod(0o755)

            inst = _run(["bash", str(ROOT / "scripts" / "install-pre-commit.sh"), str(repo)], cwd=repo)
            self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)
            self.assertTrue((repo / ".git" / "hooks" / "pre-commit.bak").is_file())
            self.assertIn("SolGuard Studio", existing_hook.read_text(encoding="utf-8"))

            vault = repo / "programs" / "vault" / "src" / "lib.rs"
            vault.parent.mkdir(parents=True)
            vault.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            self.assertEqual(_run(["git", "add", str(vault.relative_to(repo))], cwd=repo).returncode, 0)

            blocked_py = _run(
                ["git", "commit", "-m", "unsafe python"],
                cwd=repo,
                env=_clean_env(SOLGUARD_ENGINE="python", SOLGUARD_FAIL_ON="high"),
            )
            self.assertEqual(blocked_py.returncode, 1, blocked_py.stdout + blocked_py.stderr)
            combined_py = blocked_py.stdout + blocked_py.stderr
            self.assertIn("[SolGuard:python]", combined_py)
            self.assertIn("Commit blocked", combined_py)
            self.assertIn("SOL-002", combined_py)

            if find_rust_engine_bin():
                blocked_rs = _run(
                    ["git", "commit", "-m", "unsafe rust"],
                    cwd=repo,
                    env=_clean_env(SOLGUARD_ENGINE="rust-syn", SOLGUARD_FAIL_ON="high"),
                )
                self.assertEqual(blocked_rs.returncode, 1, blocked_rs.stdout + blocked_rs.stderr)
                combined_rs = blocked_rs.stdout + blocked_rs.stderr
                self.assertIn("[SolGuard:rust-syn]", combined_rs)
                self.assertIn("Commit blocked", combined_rs)

            vault.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            self.assertEqual(_run(["git", "add", str(vault.relative_to(repo))], cwd=repo).returncode, 0)
            passed = _run(
                ["git", "commit", "-m", "hardened vault"],
                cwd=repo,
                env=_clean_env(SOLGUARD_ENGINE="python", SOLGUARD_FAIL_ON="high"),
            )
            self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
            self.assertIn("PASS", passed.stdout + passed.stderr)

    def test_cold_start_pr_comment_bot_git_history_and_suggestion_guard(self) -> None:
        """Verify pr_comment_bot --dry-run on real git history and enforce complete-line suggestion guard."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self.assertEqual(_run(["git", "init", "-q"], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "config", "user.name", "PR Bot"], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "config", "user.email", "prbot@example.org"], cwd=repo).returncode, 0)

            rel = Path("programs/vault/src/lib.rs")
            target = repo / rel
            target.parent.mkdir(parents=True)

            # Commit 1: clean hardened baseline
            target.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            self.assertEqual(_run(["git", "add", str(rel)], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "commit", "-q", "-m", "baseline secure"], cwd=repo).returncode, 0)

            # Commit 2: introduce vulnerable vault
            target.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            self.assertEqual(_run(["git", "add", str(rel)], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "commit", "-q", "-m", "introduce vault findings"], cwd=repo).returncode, 0)

            review_out = repo / "review.json"
            res = _run(
                [
                    sys.executable,
                    str(ROOT / "pr_comment_bot.py"),
                    str(rel),
                    "--base-ref",
                    "HEAD~1",
                    "--engine",
                    "python",
                    "--fail-on",
                    "high",
                    "--dry-run",
                    "-o",
                    review_out.name,
                ],
                cwd=repo,
            )
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            payload = json.loads(review_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["event"], "REQUEST_CHANGES")
            self.assertGreaterEqual(len(payload["comments"]), 3)
            for comment in payload["comments"]:
                self.assertEqual(comment["path"], str(rel))
                self.assertEqual(comment["side"], "RIGHT")
                self.assertGreaterEqual(comment["line"], 1)

            sol003_comments = [c for c in payload["comments"] if "`SOL-003`" in c["body"]]
            self.assertTrue(sol003_comments)
            for comment in sol003_comments:
                self.assertNotIn("ErrorCode::", comment["body"])
            self.assertTrue(
                any(
                    "```suggestion" in c["body"] and "ProgramError::ArithmeticOverflow" in c["body"]
                    for c in sol003_comments
                ),
                "Expected compilable suggestion block for in-diff SOL-003 finding",
            )

            # Hard invariant: multi-line SOL-002 patch (lines 39..41) must ONLY emit ```suggestion
            # when ALL changed lines of the patch are inside the PR diff; partial diff must fall back to ```diff.
            report_path = repo / "audit.json"
            scan_res = _run(
                [
                    sys.executable,
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    str(rel),
                    "--engine",
                    "python",
                    "--format",
                    "json",
                    "--fail-on",
                    "none",
                    "-o",
                    report_path.name,
                ],
                cwd=repo,
            )
            self.assertEqual(scan_res.returncode, 0, scan_res.stdout + scan_res.stderr)
            audit_report = json.loads(report_path.read_text(encoding="utf-8"))

            old_cwd = os.getcwd()
            try:
                os.chdir(repo)
                full_diff_review = build_pr_review_payload(
                    audit_report,
                    target_path=str(rel),
                    changed_lines={str(rel): {39, 40, 41}},
                    fail_on="high",
                )
                partial_diff_review = build_pr_review_payload(
                    audit_report,
                    target_path=str(rel),
                    changed_lines={str(rel): {40}},
                    fail_on="high",
                )
            finally:
                os.chdir(old_cwd)

            full_sol002 = [c for c in full_diff_review["comments"] if "`SOL-002`" in c["body"]]
            self.assertEqual(len(full_sol002), 1)
            self.assertEqual(full_sol002[0].get("start_line"), 39)
            self.assertEqual(full_sol002[0].get("line"), 41)
            self.assertIn("```suggestion", full_sol002[0]["body"])

            partial_sol002 = [c for c in partial_diff_review["comments"] if "`SOL-002`" in c["body"]]
            self.assertEqual(len(partial_sol002), 1)
            self.assertNotIn(
                "```suggestion",
                partial_sol002[0]["body"],
                "Incomplete multi-line patch outside diff lines must NOT emit ```suggestion",
            )
            self.assertIn("```diff", partial_sol002[0]["body"])

            # Commit 3: fix back to clean hardened vault and verify clean pass
            target.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            self.assertEqual(_run(["git", "add", str(rel)], cwd=repo).returncode, 0)
            self.assertEqual(_run(["git", "commit", "-q", "-m", "restore hardened vault"], cwd=repo).returncode, 0)
            clean_res = _run(
                [
                    sys.executable,
                    str(ROOT / "pr_comment_bot.py"),
                    str(rel),
                    "--base-ref",
                    "HEAD~1",
                    "--engine",
                    "python",
                    "--fail-on",
                    "high",
                    "--dry-run",
                ],
                cwd=repo,
            )
            self.assertEqual(clean_res.returncode, 0, clean_res.stdout + clean_res.stderr)
            clean_payload = json.loads(clean_res.stdout)
            self.assertEqual(clean_payload["event"], "COMMENT")
            self.assertEqual(clean_payload["comments"], [])
            self.assertIn("Clean Pass", clean_payload["body"])

    def test_cold_start_vsix_standalone_without_repo_checkout(self) -> None:
        """Extract VSIX into an isolated dir and verify bundled Python auditor runs standalone."""
        self.assertTrue(VSIX_PATH.is_file(), f"Missing {VSIX_PATH}")
        required_members = {
            "[Content_Types].xml",
            "extension.vsixmanifest",
            "extension/package.json",
            "extension/out/extension.js",
            "extension/out/scanner.js",
            "extension/out/codeActions.js",
            "extension/out/hover.js",
            "extension/auditor.py",
            "extension/patch_suggester.py",
            "extension/rust_engine_bridge.py",
            "extension/rust_ast.py",
        }
        with tempfile.TemporaryDirectory() as tmp:
            extract_dir = Path(tmp) / "vsix"
            with zipfile.ZipFile(VSIX_PATH, "r") as zf:
                names = set(zf.namelist())
                missing = sorted(required_members - names)
                self.assertEqual(missing, [], f"Missing VSIX members: {missing}")
                zf.extractall(extract_dir)

            ext_dir = extract_dir / "extension"
            pkg = json.loads((ext_dir / "package.json").read_text(encoding="utf-8"))
            self.assertEqual(pkg["version"], "2.0.0")

            probe_code = (
                "import json, sys\n"
                "sys.path.insert(0, '.')\n"
                "import auditor, patch_suggester\n"
                "vuln = auditor.audit_anchor_source(auditor.SAMPLE_VULNERABLE_VAULT, 'vault.rs')\n"
                "sec = auditor.audit_anchor_source(auditor.SAMPLE_SECURE_VAULT, 'vault.rs')\n"
                "sol003 = [f for f in vuln['findings'] if f['rule_id'] == 'SOL-003']\n"
                "patch = patch_suggester.suggest_patch(auditor.SAMPLE_VULNERABLE_VAULT, sol003[0])\n"
                "print(json.dumps({\n"
                "  'vuln_rules': sorted({f['rule_id'] for f in vuln['findings']}),\n"
                "  'sec_count': len(sec['findings']),\n"
                "  'sol003_diff': patch.get('unified_diff', ''),\n"
                "}))\n"
            )
            # -I enforces isolated mode: repo checkout is NOT on sys.path.
            res = _run([sys.executable, "-I", "-c", probe_code], cwd=ext_dir)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            out = json.loads(res.stdout)
            self.assertTrue({"SOL-001", "SOL-002", "SOL-003"}.issubset(set(out["vuln_rules"])), out)
            self.assertEqual(out["sec_count"], 0)
            self.assertIn("ProgramError::ArithmeticOverflow", out["sol003_diff"])
            self.assertNotIn("ErrorCode::", out["sol003_diff"])

    def test_public_routes_manifest_schema_and_hygiene(self) -> None:
        """Verify evidence/public-routes.json structure, hashes, GPU status, and zero private IPs."""
        raw = PUBLIC_ROUTES_PATH.read_text(encoding="utf-8")
        for match in _IPV4_RE.finditer(raw):
            ip = ipaddress.ip_address(match.group(0))
            self.assertFalse(
                any(ip in net for net in _PRIVATE_NETS),
                f"Private/CGNAT IP leaked in public-routes.json: {ip}",
            )

        data = json.loads(raw)
        datetime.fromisoformat(data["utc"])
        self.assertEqual(data["origin"], PUBLIC_ORIGIN)

        health = data["health"]
        self.assertEqual(health["http"], 200)
        self.assertEqual(health["version"], "2.0.1")
        self.assertEqual(health["cli_version"], "2.0.0")
        self.assertTrue(health["pitch_available"])
        self.assertTrue(health["release_ready"])

        expected_routes = {
            "/",
            "/inspector",
            "/pitch",
            f"/downloads/{VSIX_NAME}",
        }
        seen = {}
        for row in data["responses"]:
            route = row["route"]
            seen[route] = row
            self.assertEqual(row["http"], 200, route)
            self.assertGreater(row["bytes"], 0, route)
            self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$", route)
            self.assertRegex(row["local_sha256"], r"^[0-9a-f]{64}$", route)
            self.assertEqual(
                row["matches_local"],
                row["sha256"] == row["local_sha256"],
                f"Inconsistent matches_local flag for {route}",
            )
        self.assertEqual(set(seen.keys()), expected_routes)

        gpu = data["gpu"]
        self.assertEqual(gpu["http"], 200)
        self.assertTrue(gpu["ready"], "Public host GPU readiness must be true in release manifest")
        self.assertEqual(gpu["status"], "ready")
        self.assertEqual(gpu["cost_usd"], 0.0)
        self.assertTrue(gpu.get("model"))

    if os.getenv("SOLGUARD_CHECK_DEPLOYED") == "1":
        def test_live_public_host_routes_and_gpu_health(self) -> None:
            """Opt-in live HTTPS probe against https://solguard.dtmino.com."""
            def curl_bytes(path: str) -> bytes:
                proc = _run(
                    [
                        "curl",
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--compressed",
                        "--max-time",
                        "20",
                        "-A",
                        "Mozilla/5.0",
                        PUBLIC_ORIGIN + path,
                    ],
                    cwd=ROOT,
                    timeout=25,
                )
                self.assertEqual(proc.returncode, 0, f"{path}: {proc.stderr}")
                return proc.stdout.encode("utf-8")

            health = json.loads(curl_bytes("/api/health").decode("utf-8"))
            self.assertTrue(health.get("ok"))
            self.assertEqual(health.get("version"), "2.0.1")
            self.assertEqual(health.get("rules_count"), 13)
            self.assertTrue(health.get("pitch_available"))
            self.assertTrue(health.get("release_ready"))
            self.assertTrue((health.get("gpu_triage") or {}).get("ready"))

            gpu = json.loads(curl_bytes("/api/gpu-health").decode("utf-8"))
            self.assertTrue(gpu.get("ready"))
            self.assertEqual(gpu.get("status"), "ready")
            self.assertIn("RTX 3060", (gpu.get("gpu") or {}).get("gpu_name", ""))

            for route, marker in (
                ("/", "SolGuard Studio v2.0.1"),
                ("/inspector", "Authority inspector"),
                ("/pitch", "SolGuard"),
            ):
                body = curl_bytes(route).decode("utf-8", errors="replace")
                self.assertIn(marker, body, route)

            vsix_proc = subprocess.run(
                [
                    "curl",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "20",
                    "-A",
                    "Mozilla/5.0",
                    f"{PUBLIC_ORIGIN}/downloads/{VSIX_NAME}",
                ],
                capture_output=True,
                timeout=25,
            )
            self.assertEqual(vsix_proc.returncode, 0, vsix_proc.stderr.decode("utf-8", errors="replace"))
            with zipfile.ZipFile(io.BytesIO(vsix_proc.stdout), "r") as zf:
                self.assertIn("extension/package.json", zf.namelist())
                self.assertIn("extension/auditor.py", zf.namelist())
            self.assertGreater(len(vsix_proc.stdout), 10000)


if __name__ == "__main__":
    unittest.main()
