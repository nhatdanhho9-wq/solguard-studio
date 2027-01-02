#!/usr/bin/env python3
"""Comprehensive tests for SolGuard Studio v2.0 DX Tooling:
- patch_suggester.py (deterministic unified diffs + Attack-Path metadata)
- pr_comment_bot.py (GitHub PR review payload, diff scoping, suggestion blocks)
- scripts/solguard-pre-commit.sh & install-pre-commit.sh (git hook gate)
- vscode-extension/solguard-vscode-2.0.0.vsix (compiled VSIX integrity + Node E2E)
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent

from auditor import SAMPLE_SECURE_VAULT, SAMPLE_VULNERABLE_VAULT, audit_anchor_source
from patch_suggester import build_attack_path, suggest_patch, suggest_patches_for_report
from pr_comment_bot import build_pr_review_payload, parse_unified_diff_lines


class TestPatchSuggester(unittest.TestCase):
    def test_vulnerable_vault_patches_and_attack_paths(self) -> None:
        report = audit_anchor_source(SAMPLE_VULNERABLE_VAULT, "vault.rs")
        patches = suggest_patches_for_report(report, {"vault.rs": SAMPLE_VULNERABLE_VAULT})
        self.assertEqual(len(patches), len(report["findings"]))
        by_rule = {p["rule_id"]: p for p in patches}

        self.assertIn("SOL-001", by_rule)
        self.assertIn("Signer<'info>", "\n".join(by_rule["SOL-001"]["patched_lines"]))
        self.assertIn("--- a/vault.rs", by_rule["SOL-001"]["unified_diff"])
        self.assertIn("+++ b/vault.rs", by_rule["SOL-001"]["unified_diff"])
        self.assertIn("```suggestion", by_rule["SOL-001"]["github_suggestion"])

        self.assertIn("SOL-002", by_rule)
        self.assertIn("has_one", "\n".join(by_rule["SOL-002"]["patched_lines"]))

        self.assertIn("SOL-003", by_rule)
        self.assertIn("checked_", "\n".join(by_rule["SOL-003"]["patched_lines"]))

        self.assertIn("SOL-004", by_rule)
        self.assertTrue(
            "Program<" in "\n".join(by_rule["SOL-004"]["patched_lines"])
            or "require_keys_eq!" in "\n".join(by_rule["SOL-004"]["patched_lines"])
        )

        for p in patches:
            ap = p["attack_path"]
            self.assertGreaterEqual(len(ap["exploit_steps"]), 3)
            self.assertTrue(ap["missing_constraint"])
            self.assertTrue(ap["state_impact"])
            self.assertTrue(ap["mitigation"])

    def test_vault_quick_fix_uses_anchor_error_and_valid_program_id(self) -> None:
        source = SAMPLE_VULNERABLE_VAULT
        # Anchor's declare_id! requires exactly 32 decoded bytes in Base58.
        program_id = source.split('declare_id!("', 1)[1].split('"', 1)[0]
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        value = 0
        for char in program_id:
            self.assertIn(char, alphabet)
            value = value * 58 + alphabet.index(char)
        leading_zeroes = len(program_id) - len(program_id.lstrip("1"))
        self.assertEqual(leading_zeroes + (value.bit_length() + 7) // 8, 32)

        patch = suggest_patch(source, {"rule_id": "SOL-003", "file": "vault.rs", "line": 14})
        self.assertEqual(patch["patched_lines"], [
            "        vault.balance = vault.balance.checked_sub(amount)"
            ".ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;"
        ])

    def test_compound_arithmetic_and_pda_bump_patches(self) -> None:
        src = (
            "pub fn add(v: &mut Vault, amt: u64) {\n"
            "    v.balance += amt;\n"
            "}\n"
            "#[account(mut, seeds = [b\"pool\", authority.key().as_ref()])]\n"
            "pub pool: Account<'info, Pool>,\n"
        )
        p_math = suggest_patch(src, {"rule_id": "SOL-003", "file": "lib.rs", "line": 2, "title": "Math", "fix": ""})
        self.assertIn("v.balance = v.balance.checked_add(amt).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;", p_math["patched_lines"][0])

        p_pda = suggest_patch(src, {"rule_id": "SOL-010", "file": "lib.rs", "line": 4, "title": "PDA", "fix": ""})
        self.assertIn(", bump)]", p_pda["patched_lines"][0])

    def test_sol011_sol012_sol013_dedicated_patches(self) -> None:
        # SOL-011: Duplicate mutable accounts -> real constraint = user_a.key() != user_b.key()
        c11 = ROOT / "benchmark" / "cases" / "sealevel_attacks" / "6-duplicate-mutable-accounts__insecure" / "src" / "lib.rs"
        src11 = c11.read_text(encoding="utf-8")
        rep11 = audit_anchor_source(src11, "lib.rs")
        f11 = next(f for f in rep11["findings"] if f["rule_id"] == "SOL-011")
        p11 = suggest_patch(src11, f11)
        self.assertEqual(p11["confidence"], "high")
        self.assertIn("constraint = user_a.key() != user_b.key()", "\n".join(p11["patched_lines"]))
        self.assertEqual(p11["attack_path"]["constraint_category"], "Duplicate Mutable Account Isolation")

        # SOL-012: Manual re-initialization -> is_initialized guard
        c12 = ROOT / "benchmark" / "cases" / "sealevel_attacks" / "4-initialization__insecure" / "src" / "lib.rs"
        src12 = c12.read_text(encoding="utf-8")
        rep12 = audit_anchor_source(src12, "lib.rs")
        f12 = next(f for f in rep12["findings"] if f["rule_id"] == "SOL-012")
        p12 = suggest_patch(src12, f12)
        self.assertEqual(p12["confidence"], "high")
        self.assertIn("AccountAlreadyInitialized", "\n".join(p12["patched_lines"]))

        # SOL-013: Raw sysvar AccountInfo -> typed Sysvar<'info, Rent>
        c13 = ROOT / "benchmark" / "cases" / "sealevel_attacks" / "10-sysvar-address-checking__insecure" / "src" / "lib.rs"
        src13 = c13.read_text(encoding="utf-8")
        rep13 = audit_anchor_source(src13, "lib.rs")
        f13 = next(f for f in rep13["findings"] if f["rule_id"] == "SOL-013")
        p13 = suggest_patch(src13, f13)
        self.assertEqual(p13["confidence"], "high")
        self.assertIn("Sysvar<'info, Rent>", "\n".join(p13["patched_lines"]))
        self.assertNotIn("// SolGuard fix", "\n".join(p13["patched_lines"]))

    def test_inline_attr_compound_div_and_multiline_pda_patches(self) -> None:
        # 1. Compound /= and binary / checked_div patches
        src_div = (
            "pub fn split(v: &mut Vault, d: u64) {\n"
            "    v.balance /= d;\n"
            "    let share = v.balance / d;\n"
            "}\n"
        )
        p_cdiv = suggest_patch(src_div, {"rule_id": "SOL-003", "file": "lib.rs", "line": 2, "title": "Div", "fix": ""})
        self.assertEqual(p_cdiv["confidence"], "high")
        self.assertIn("v.balance = v.balance.checked_div(d).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;", p_cdiv["patched_lines"][0])
        p_bdiv = suggest_patch(src_div, {"rule_id": "SOL-003", "file": "lib.rs", "line": 3, "title": "Div", "fix": ""})
        self.assertEqual(p_bdiv["confidence"], "high")
        self.assertIn("let share = v.balance.checked_div(d).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?;", p_bdiv["patched_lines"][0])

        # 2. Inline #[account(...)] fields merge constraints without duplicating #[account(mut)]
        src_inline = (
            "use anchor_lang::prelude::*;\n"
            "#[derive(Accounts)]\n"
            "pub struct InlineAccounts<'info> {\n"
            "    #[account(mut)] pub vault: Account<'info, Vault>,\n"
            "    #[account(mut)] pub authority: AccountInfo<'info>,\n"
            "    #[account(mut)] pub rent: AccountInfo<'info>,\n"
            '    #[account(mut, seeds = [b"pool"])] pub pool: Account<\'info, Pool>,\n'
            "}\n"
            "#[derive(Accounts)]\n"
            "pub struct InlineDup<'info> {\n"
            "    #[account(mut, has_one = authority)] pub user_a: Account<'info, User>,\n"
            "    #[account(mut, has_one = authority)] pub user_b: Account<'info, User>,\n"
            "    pub authority: Signer<'info>,\n"
            "}\n"
        )
        p1 = suggest_patch(src_inline, {"rule_id": "SOL-001", "file": "lib.rs", "line": 5, "title": "Signer", "fix": ""})
        self.assertEqual(p1["patched_lines"], ["    #[account(mut)] pub authority: Signer<'info>,"])
        p2 = suggest_patch(src_inline, {"rule_id": "SOL-002", "file": "lib.rs", "line": 4, "title": "Owner", "fix": ""})
        self.assertEqual(
            p2["patched_lines"],
            [
                "    #[account(mut, has_one = authority)] pub vault: Account<'info, Vault>,",
                "    #[account(mut)] pub authority: Signer<'info>,",
            ],
        )
        p10 = suggest_patch(src_inline, {"rule_id": "SOL-010", "file": "lib.rs", "line": 7, "title": "PDA", "fix": ""})
        self.assertEqual(p10["patched_lines"], ['    #[account(mut, seeds = [b"pool"], bump)] pub pool: Account<\'info, Pool>,'])
        p11 = suggest_patch(src_inline, {"rule_id": "SOL-011", "file": "lib.rs", "line": 11, "title": "Dup", "fix": ""})
        self.assertEqual(
            p11["patched_lines"],
            ["    #[account(mut, has_one = authority, constraint = user_a.key() != user_b.key())] pub user_a: Account<'info, User>,"],
        )
        p13 = suggest_patch(src_inline, {"rule_id": "SOL-013", "file": "lib.rs", "line": 6, "title": "Sysvar", "fix": ""})
        self.assertEqual(p13["patched_lines"], ["    #[account(mut)] pub rent: Sysvar<'info, Rent>,"])

        # 3. Multi-line and split-assignment Pubkey::create_program_address patches preserve variable & seeds
        c5_multi = ROOT / "benchmark" / "cases" / "solguard_extended" / "sol005_user_bump_create_pda__insecure" / "src" / "lib.rs"
        src5_m = c5_multi.read_text(encoding="utf-8")
        p5_m = suggest_patch(src5_m, {"rule_id": "SOL-005", "file": "lib.rs", "line": 10, "title": "PDA", "fix": ""})
        self.assertEqual(p5_m["confidence"], "high")
        self.assertEqual((p5_m["start_line"], p5_m["end_line"]), (10, 13))
        self.assertIn("let (derived, canonical_bump) = Pubkey::find_program_address(&[b\"escrow\", ctx.accounts.owner.key.as_ref()], ctx.program_id);", p5_m["patched_lines"][0])

        c5_split = ROOT / "benchmark" / "cases" / "sealevel_attacks" / "7-bump-seed-canonicalization__insecure" / "src" / "lib.rs"
        src5_s = c5_split.read_text(encoding="utf-8")
        p5_s = suggest_patch(src5_s, {"rule_id": "SOL-005", "file": "lib.rs", "line": 11, "title": "PDA", "fix": ""})
        self.assertEqual(p5_s["confidence"], "high")
        self.assertEqual((p5_s["start_line"], p5_s["end_line"]), (10, 11))
        self.assertIn("let (address, canonical_bump) = Pubkey::find_program_address(&[key.to_le_bytes().as_ref()], ctx.program_id);", p5_s["patched_lines"][0])


class TestPrCommentBot(unittest.TestCase):
    def test_parse_unified_diff_lines(self) -> None:
        diff = (
            "diff --git a/programs/vault/src/lib.rs b/programs/vault/src/lib.rs\n"
            "--- a/programs/vault/src/lib.rs\n"
            "+++ b/programs/vault/src/lib.rs\n"
            "@@ -10,0 +11,3 @@ pub mod vault {\n"
            "+    pub authority: AccountInfo<'info>,\n"
            "+    vault.balance = vault.balance - amount;\n"
            "+    Ok(())\n"
        )
        changed = parse_unified_diff_lines(diff)
        self.assertEqual(changed["programs/vault/src/lib.rs"], {11, 12, 13})

    def test_dry_run_vulnerable_and_secure_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vuln_file = pathlib.Path(td) / "vault.rs"
            vuln_file.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            proc = subprocess.run(
                ["python3", str(ROOT / "pr_comment_bot.py"), str(vuln_file), "--dry-run", "--fail-on", "high"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["event"], "REQUEST_CHANGES")
            self.assertGreaterEqual(len(payload["comments"]), 4)
            self.assertTrue(any("```suggestion" in c["body"] for c in payload["comments"]))

            # Verify SOL-002 emits 1-click GitHub suggestion anchored on #[account(mut)] attribute line
            sol002_comments = [c for c in payload["comments"] if "`SOL-002`" in c["body"]]
            self.assertGreaterEqual(len(sol002_comments), 1)
            self.assertTrue(
                all("```suggestion" in c["body"] and "has_one = authority" in c["body"] for c in sol002_comments),
                f"Expected 1-click GitHub suggestion on SOL-002: {sol002_comments}",
            )

            # Scoped diff filtering test: if only the field line (not full patch span) changed, keep diff fallback safely
            report = audit_anchor_source(SAMPLE_VULNERABLE_VAULT, "vault.rs")
            withdraw_sol002 = next(
                f for f in report["findings"] if f["rule_id"] == "SOL-002" and "Withdraw.vault" in f["title"]
            )
            close_sol002 = next(
                f for f in report["findings"] if f["rule_id"] == "SOL-002" and "CloseVault.vault" in f["title"]
            )
            scoped_field_only = build_pr_review_payload(
                report,
                target_path=str(vuln_file),
                changed_lines={"vault.rs": {withdraw_sol002["line"]}},
                fail_on="high",
            )
            self.assertEqual(len(scoped_field_only["comments"]), 1)
            self.assertEqual(scoped_field_only["comments"][0]["line"], withdraw_sol002["line"])
            self.assertIn("```diff", scoped_field_only["comments"][0]["body"])

            # Multi-line SOL-002 patch on Withdraw.vault (lines 39..41): partial overlap falls back to diff,
            # while full span emits GitHub multi-line 1-click suggestion (start_line=39, line=41).
            scoped_partial_multi = build_pr_review_payload(
                report,
                target_path=str(vuln_file),
                changed_lines={"vault.rs": {withdraw_sol002["line"] - 1, withdraw_sol002["line"]}},
                fail_on="high",
            )
            self.assertEqual(len(scoped_partial_multi["comments"]), 1)
            self.assertIn("```diff", scoped_partial_multi["comments"][0]["body"])

            scoped_full_multi = build_pr_review_payload(
                report,
                target_path=str(vuln_file),
                changed_lines={
                    "vault.rs": {
                        withdraw_sol002["line"] - 1,
                        withdraw_sol002["line"],
                        withdraw_sol002["line"] + 1,
                    }
                },
                fail_on="high",
            )
            withdraw_multi = next(
                c for c in scoped_full_multi["comments"] if "`SOL-002`" in c["body"] and "Withdraw.vault" in c["body"]
            )
            self.assertEqual(withdraw_multi.get("start_line"), withdraw_sol002["line"] - 1)
            self.assertEqual(withdraw_multi.get("start_side"), "RIGHT")
            self.assertEqual(withdraw_multi["line"], withdraw_sol002["line"] + 1)
            self.assertIn("```suggestion", withdraw_multi["body"])
            self.assertIn("has_one = authority", withdraw_multi["body"])
            self.assertIn("pub authority: Signer<'info>,", withdraw_multi["body"])

            # Single-line attribute patch on CloseVault.vault: both attribute+field and attr-only anchor on line - 1
            scoped_both = build_pr_review_payload(
                report,
                target_path=str(vuln_file),
                changed_lines={"vault.rs": {close_sol002["line"] - 1, close_sol002["line"]}},
                fail_on="high",
            )
            self.assertEqual(len(scoped_both["comments"]), 1)
            self.assertEqual(scoped_both["comments"][0]["line"], close_sol002["line"] - 1)
            self.assertIn("```suggestion", scoped_both["comments"][0]["body"])

            # If ONLY the #[account(mut)] attribute line changed (e.g. PR dropped has_one), still flag & suggest on it
            scoped_attr_only = build_pr_review_payload(
                report,
                target_path=str(vuln_file),
                changed_lines={"vault.rs": {close_sol002["line"] - 1}},
                fail_on="high",
            )
            self.assertEqual(len(scoped_attr_only["comments"]), 1)
            self.assertEqual(scoped_attr_only["comments"][0]["line"], close_sol002["line"] - 1)
            self.assertIn("```suggestion", scoped_attr_only["comments"][0]["body"])
            self.assertIn("has_one = authority", scoped_attr_only["comments"][0]["body"])

            # Unrelated line in the same file remains cleanly filtered out
            scoped_unrelated = build_pr_review_payload(
                report,
                target_path=str(vuln_file),
                changed_lines={"vault.rs": {1}},
                fail_on="high",
            )
            self.assertEqual(scoped_unrelated["comments"], [])

            # Secure file passes with exit 0
            sec_file = pathlib.Path(td) / "secure.rs"
            sec_file.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")
            proc_ok = subprocess.run(
                ["python3", str(ROOT / "pr_comment_bot.py"), str(sec_file), "--dry-run", "--fail-on", "high"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            ok_payload = json.loads(proc_ok.stdout)
            self.assertEqual(ok_payload["event"], "COMMENT")
            self.assertEqual(ok_payload["comments"], [])


class TestPreCommitAndVsix(unittest.TestCase):
    def test_pre_commit_script_blocks_vuln_and_passes_secure(self) -> None:
        hook_script = ROOT / "scripts" / "solguard-pre-commit.sh"
        with tempfile.TemporaryDirectory() as td:
            vuln = pathlib.Path(td) / "vuln.rs"
            sec = pathlib.Path(td) / "sec.rs"
            vuln.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")
            sec.write_text(SAMPLE_SECURE_VAULT, encoding="utf-8")

            r_vuln = subprocess.run(["bash", str(hook_script), str(vuln)], capture_output=True, text=True)
            self.assertEqual(r_vuln.returncode, 1)
            self.assertIn("Commit blocked", r_vuln.stdout)
            self.assertIn("Signer<'info>", r_vuln.stdout)

            r_sec = subprocess.run(["bash", str(hook_script), str(sec)], capture_output=True, text=True)
            self.assertEqual(r_sec.returncode, 0, r_sec.stdout + r_sec.stderr)
            self.assertIn("PASS", r_sec.stdout)

            # Verify explicit dual-engine mode: Rust syn 2.0 catches SOL-011 with concrete non-aliasing diff
            dup_case = ROOT / "benchmark" / "cases" / "sealevel_attacks" / "6-duplicate-mutable-accounts__insecure" / "src" / "lib.rs"
            env_rust = dict(os.environ, SOLGUARD_ENGINE="rust-syn")
            r_rust = subprocess.run(["bash", str(hook_script), str(dup_case)], capture_output=True, text=True, env=env_rust)
            self.assertEqual(r_rust.returncode, 1, r_rust.stdout + r_rust.stderr)
            self.assertIn("[SolGuard:rust-syn]", r_rust.stdout)
            self.assertIn("SOL-011", r_rust.stdout)
            self.assertIn("constraint = user_a.key() != user_b.key()", r_rust.stdout)

            env_py = dict(os.environ, SOLGUARD_ENGINE="python")
            r_py = subprocess.run(["bash", str(hook_script), str(sec)], capture_output=True, text=True, env=env_py)
            self.assertEqual(r_py.returncode, 0, r_py.stdout + r_py.stderr)
            self.assertIn("[SolGuard:python] PASS", r_py.stdout)

            # Verify pre-commit respects workspace [profile.release] overflow-checks = true on relative paths
            ws_root = pathlib.Path(td) / "ws_repo"
            prog_src = ws_root / "programs" / "vault" / "src"
            prog_src.mkdir(parents=True)
            (ws_root / ".git").mkdir()
            (ws_root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["programs/*"]\n\n[profile.release]\noverflow-checks = true\n',
                encoding="utf-8",
            )
            (prog_src / "lib.rs").write_text(
                "use anchor_lang::prelude::*;\n"
                "#[program]\n"
                "pub mod v {\n"
                "    use super::*;\n"
                "    pub fn withdraw(ctx: Context<W>, amount: u64) -> Result<()> {\n"
                "        ctx.accounts.vault.balance -= amount;\n"
                "        Ok(())\n"
                "    }\n"
                "}\n"
                "#[derive(Accounts)]\n"
                "pub struct W<'info> {\n"
                "    #[account(mut, has_one = authority)]\n"
                "    pub vault: Account<'info, VaultState>,\n"
                "    pub authority: Signer<'info>,\n"
                "}\n"
                "#[account]\n"
                "pub struct VaultState { pub authority: Pubkey, pub balance: u64 }\n",
                encoding="utf-8",
            )
            for eng in ("rust-syn", "python"):
                r_ovf = subprocess.run(
                    ["bash", str(hook_script), "programs/vault/src/lib.rs"],
                    cwd=str(ws_root),
                    capture_output=True,
                    text=True,
                    env=dict(os.environ, SOLGUARD_ENGINE=eng),
                )
                self.assertEqual(r_ovf.returncode, 1, f"{eng}: {r_ovf.stdout + r_ovf.stderr}")
                self.assertIn(f"[SolGuard:{eng}] REVIEW", r_ovf.stdout)
                self.assertIn("SOL-003 suppressed: 1", r_ovf.stdout)
                self.assertIn("panic", r_ovf.stdout)
                self.assertNotIn("PASS", r_ovf.stdout)

    def test_install_pre_commit_in_temp_git_repo(self) -> None:
        installer = ROOT / "scripts" / "install-pre-commit.sh"
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init", "-q", td], check=True)
            r = subprocess.run(["bash", str(installer), td], capture_output=True, text=True, check=True)
            hook = pathlib.Path(td) / ".git" / "hooks" / "pre-commit"
            self.assertTrue(hook.is_file())
            self.assertTrue(os.access(hook, os.X_OK))
            self.assertIn("solguard-pre-commit.sh", hook.read_text(encoding="utf-8"))

    def test_vsix_package_integrity_and_node_tests(self) -> None:
        vsix = ROOT / "vscode-extension" / "solguard-vscode-2.0.0.vsix"
        self.assertTrue(vsix.is_file(), f"Missing VSIX archive: {vsix}")
        with zipfile.ZipFile(vsix, "r") as zf:
            names = set(zf.namelist())
            self.assertIsNone(zf.testzip())
            for req in (
                "[Content_Types].xml",
                "extension.vsixmanifest",
                "extension/package.json",
                "extension/out/extension.js",
                "extension/out/codeActions.js",
                "extension/out/hover.js",
                "extension/out/scanner.js",
            ):
                self.assertIn(req, names, f"Missing {req} inside VSIX")
            for asset in ("out/codeActions.js", "README.md", "package.json"):
                self.assertEqual(zf.read("extension/" + asset), (vsix.parent / asset).read_bytes(), asset)
            self.assertIn(b"solguard.cliDir", zf.read("extension/README.md"))
        r = subprocess.run(
            ["node", str(ROOT / "vscode-extension" / "test" / "extension.test.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("VSCODE_EXTENSION_TEST PASS", r.stdout)

    def test_cli_fix_preview_text_json_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vuln = pathlib.Path(td) / "vault.rs"
            vuln.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")

            r_txt = subprocess.run(
                ["python3", str(ROOT / "solguard_cli.py"), "scan", str(vuln), "--fix-preview"],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Patch Preview:", r_txt.stdout)
            self.assertIn("--- a/vault.rs", r_txt.stdout)
            self.assertIn("Signer<'info>", r_txt.stdout)

            r_json = subprocess.run(
                ["python3", str(ROOT / "solguard_cli.py"), "scan", str(vuln), "--format", "json", "--fix-preview"],
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(r_json.stdout)
            self.assertEqual(data["engine"], "python-stdlib")
            self.assertEqual(data["engine_used"], "python-stdlib")
            self.assertTrue(data["fix_preview_enabled"])
            self.assertEqual(data["patches_generated"], len(data["findings"]))
            self.assertTrue(all("patch" in f and "attack_path" in f["patch"] for f in data["findings"]))

            r_sarif = subprocess.run(
                ["python3", str(ROOT / "solguard_cli.py"), "scan", str(vuln), "--format", "sarif", "--fix-preview"],
                capture_output=True,
                text=True,
                check=True,
            )
            sarif = json.loads(r_sarif.stdout)
            first_props = sarif["runs"][0]["results"][0]["properties"]
            self.assertIn("unifiedDiff", first_props)
            self.assertIn("attackPath", first_props)

            r_rust = subprocess.run(
                [
                    "python3",
                    str(ROOT / "solguard_cli.py"),
                    "scan",
                    str(vuln),
                    "--engine",
                    "rust-syn",
                    "--format",
                    "sarif",
                    "--fix-preview",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            sarif_rs = json.loads(r_rust.stdout)
            rule_ids = {r["id"] for r in sarif_rs["runs"][0]["tool"]["driver"]["rules"]}
            self.assertTrue({"SOL-011", "SOL-012", "SOL-013"}.issubset(rule_ids))
            self.assertGreaterEqual(len(sarif_rs["runs"][0]["results"]), 6)

            # Dual-engine CLI + PR bot verification (Rust syn 2.0 13-rule engine)
            r_rust = subprocess.run(
                ["python3", str(ROOT / "solguard_cli.py"), "scan", str(vuln), "--engine", "rust", "--format", "sarif", "--fix-preview"],
                capture_output=True,
                text=True,
                check=True,
            )
            rust_sarif = json.loads(r_rust.stdout)
            rust_rule_ids = {r["id"] for r in rust_sarif["runs"][0]["tool"]["driver"]["rules"]}
            self.assertGreaterEqual(len(rust_rule_ids), 13)
            self.assertIn("SOL-011", rust_rule_ids)

            r_pr_rust = subprocess.run(
                ["python3", str(ROOT / "pr_comment_bot.py"), str(vuln), "--engine", "auto", "--dry-run", "--fail-on", "high"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pr_rust.returncode, 1, r_pr_rust.stderr)
            pr_payload = json.loads(r_pr_rust.stdout)
            self.assertEqual(pr_payload["event"], "REQUEST_CHANGES")
            self.assertGreaterEqual(len(pr_payload["comments"]), 4)

    def test_cli_rust_syn_engine_scan_sarif_and_rules(self) -> None:
        r_rules = subprocess.run(
            ["python3", str(ROOT / "solguard_cli.py"), "rules", "--engine", "rust-syn", "--format", "json"],
            capture_output=True,
            text=True,
            check=True,
        )
        rules_data = json.loads(r_rules.stdout)
        rule_ids = {r["id"] for r in rules_data["rules"]}
        self.assertEqual(len(rule_ids), 13)
        self.assertTrue({"SOL-011", "SOL-012", "SOL-013"}.issubset(rule_ids))

        dup_case = ROOT / "benchmark" / "cases" / "sealevel_attacks" / "6-duplicate-mutable-accounts__insecure"
        r_sarif = subprocess.run(
            [
                "python3",
                str(ROOT / "solguard_cli.py"),
                "scan",
                str(dup_case),
                "--engine",
                "rust-syn",
                "--format",
                "sarif",
                "--fix-preview",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        sarif = json.loads(r_sarif.stdout)
        driver_rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(len(driver_rule_ids), 13)
        result_rule_ids = {res["ruleId"] for res in sarif["runs"][0]["results"]}
        self.assertIn("SOL-011", result_rule_ids)

    def test_github_workflows_v2_dual_engine_and_fix_preview(self) -> None:
        wf_dir = ROOT / ".github" / "workflows"
        for name in ("solguard-audit.yml", "solguard-pr-review.yml"):
            txt = (wf_dir / name).read_text(encoding="utf-8")
            self.assertIn("--engine", txt, f"{name} missing --engine wiring")
            self.assertIn("--fix-preview", txt, f"{name} missing --fix-preview wiring")
            self.assertIn('python-version: "3.12"', txt, f"{name} should standardize on Python 3.12")

    def test_pinpoint_attack_path_targets_across_cli_sarif_and_pr_bot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "vault.rs"
            p.write_text(SAMPLE_VULNERABLE_VAULT, encoding="utf-8")

            for engine in ("python", "rust-syn"):
                text_proc = subprocess.run(
                    [sys.executable, str(ROOT / "solguard_cli.py"), "scan", str(p), "--engine", engine, "--fix-preview"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("Target: fn withdraw() -> Withdraw.authority", text_proc.stdout, engine)
                self.assertIn("Target: fn withdraw() -> Withdraw.vault", text_proc.stdout, engine)

                sarif_proc = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "solguard_cli.py"),
                        "scan",
                        str(p),
                        "--engine",
                        engine,
                        "--format",
                        "sarif",
                        "--fix-preview",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                sarif = json.loads(sarif_proc.stdout)
                targets = {
                    res["properties"]["attackPath"].get("target_label")
                    for res in sarif["runs"][0]["results"]
                    if isinstance(res.get("properties", {}).get("attackPath"), dict)
                }
                self.assertIn("fn withdraw() -> Withdraw.authority", targets, engine)
                self.assertIn("fn withdraw() -> Withdraw.vault", targets, engine)

                bot_proc = subprocess.run(
                    [sys.executable, str(ROOT / "pr_comment_bot.py"), str(p), "--engine", engine, "--dry-run"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(bot_proc.returncode, 1, bot_proc.stderr)
                payload = json.loads(bot_proc.stdout)
                self.assertTrue(payload["metadata"].get("engine"), engine)
                bodies = "\n".join(c["body"] for c in payload["comments"])
                self.assertIn("**Vulnerable Target:** `fn withdraw() -> Withdraw.authority`", bodies, engine)
                self.assertIn("**Vulnerable Target:** `fn withdraw() -> Withdraw.vault`", bodies, engine)


if __name__ == "__main__":
    unittest.main()
