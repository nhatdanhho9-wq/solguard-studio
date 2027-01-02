"""A deletion can introduce a finding even if GitHub has no right-side line for it."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from rust_engine_bridge import find_rust_engine_bin

ROOT = Path(__file__).resolve().parents[1]
ATTR = "    #[account(signer)]\n"
SOURCE = """#[derive(Accounts)]
pub struct Action<'info> {
    /// CHECK: signer
    #[account(signer)]
    pub authority: AccountInfo<'info>,
}
"""


class RustBaseline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.env = dict(os.environ, GITHUB_TOKEN="", GIT_CONFIG_GLOBAL=os.devnull,
                        SOLGUARD_AST_BIN=find_rust_engine_bin() or "")
        self.command("git", "init", "-q")
        self.file = self.repo / "my vault/lib.rs"
        self.file.parent.mkdir()

    def command(self, *args, rc=0):
        result = subprocess.run(args, cwd=self.repo, capture_output=True, text=True, timeout=30, env=self.env)
        self.assertEqual(result.returncode, rc, result.stderr + result.stdout)
        return result.stdout

    def commit(self, source):
        self.file.write_text(source)
        self.command("git", "add", "my vault")
        self.command("git", "-c", "user.name=Tests", "-c", "user.email=test@example.org", "commit", "-qm", "test")

    def review(self, engine, rc, *extra, threshold="high"):
        return json.loads(self.command(sys.executable, ROOT / "pr_comment_bot.py", "my vault", "--dry-run",
                                       "--engine", engine, "--fail-on", threshold, *extra, rc=rc))

    def test_same_total_different_account_after_deletion(self):
        unsafe = SOURCE.replace(ATTR, "")
        other = SOURCE.replace("Action", "Other")
        self.commit(unsafe + other)
        self.commit(SOURCE + other.replace(ATTR, ""))
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, 1, "--base-ref", "HEAD~1")
                self.assertEqual(payload["event"], "REQUEST_CHANGES")
                self.assertIn("Other.authority", payload["body"])
                self.assertEqual(payload["comments"], [])
                self.assertFalse(self.review(engine, 0, "--base-ref", "HEAD~1",
                                             threshold="none")["metadata"]["has_blocking"])

    def test_removed_unrelated_line_shifts_existing_finding(self):
        unsafe = SOURCE.replace(ATTR, "")
        self.commit("// documentation\n" + unsafe)
        self.commit(unsafe)
        for engine in ("python", "rust-syn"):
            payload = self.review(engine, 0, "--base-ref", "HEAD~1")
            self.assertFalse(payload["metadata"]["has_blocking"])
            self.assertNotIn("Clean Pass", payload["body"])

    def test_mixed_diff_cannot_hide_deleted_guard_without_baseline(self):
        self.commit(SOURCE)
        self.commit(SOURCE.replace(ATTR, "") + "// another change\n")
        (self.repo / "diff").write_text(self.command("git", "diff", "-U0", "HEAD~1", "HEAD"))
        payload = self.review("python", 1, "--diff-file", "diff")
        self.assertIn("REVIEW", payload["body"])
        self.assertEqual(payload["comments"], [])
        payload = self.review("python", 1, "--base-ref", "HEAD~1")
        self.assertEqual(payload["event"], "REQUEST_CHANGES")
        self.assertEqual(payload["comments"], [])

    def test_patch_without_base_cannot_certify_a_deletion(self):
        self.commit(SOURCE)
        self.commit(SOURCE.replace(ATTR, ""))
        (self.repo / "diff").write_text(self.command("git", "diff", "-U0", "HEAD~1", "HEAD"))
        payload = self.review("python", 1, "--diff-file", "diff")
        self.assertIn("REVIEW", payload["body"])
        self.assertIsNone(payload["metadata"]["security_score"])
        self.assertEqual(payload["comments"], [])

    def test_deleted_bump_helper_blocks_high_without_an_inline_anchor(self):
        guard = "        let (_pda, _canonical) = Pubkey::find_program_address(&[b\"vault\"], &_ctx.program_id);\n"
        safe = """use anchor_lang::prelude::*;
#[program]
pub mod pda_safe {
    use super::*;
    pub fn derive(_ctx: Context<UpdateBal>, bump: u8) -> Result<()> {
        let (_pda, _canonical) = Pubkey::find_program_address(&[b"vault"], &_ctx.program_id);
        let _again = Pubkey::create_program_address(&[b"vault", &[bump]], &_ctx.program_id).unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct UpdateBal<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
"""
        self.commit(safe)
        self.commit(safe.replace(guard, ""))
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                blocked = self.review(engine, 1, "--base-ref", "HEAD~1")
                self.assertEqual(blocked["event"], "REQUEST_CHANGES")
                self.assertEqual(blocked["comments"], [])
                self.assertIn("SOL-005", blocked["body"])
                self.assertGreaterEqual(blocked["metadata"]["rust_new_findings_outside_diff"], 1)
                advisory = self.review(engine, 0, "--base-ref", "HEAD~1", threshold="critical")
                self.assertFalse(advisory["metadata"]["has_blocking"])
                self.assertIn("SOL-005", advisory["body"])

    def test_shifted_high_deleted_bug_and_medium_threshold(self):
        arith = (ROOT / "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs").read_text()
        self.commit(arith)
        self.commit(arith.replace("    use super::*;\n", ""))
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine, case="shift"):
                payload = self.review(engine, 0, "--base-ref", "HEAD~1")
                self.assertFalse(payload["metadata"]["has_blocking"])
                self.assertNotIn("Clean Pass", payload["body"])
                self.assertEqual(payload["metadata"]["rust_new_findings_outside_diff"], 0)
        self.commit(arith.replace("        ctx.accounts.vault.balance -= amount;\n", ""))
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine, case="removed"):
                payload = self.review(engine, 0, "--base-ref", "HEAD~1")
                self.assertFalse(payload["metadata"]["has_blocking"])
        checked = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Feed<'info> {
    /// CHECK: oracle
    pub pyth: AccountInfo<'info>,
}
"""
        self.commit(checked)
        self.commit(checked.replace("    /// CHECK: oracle\n", ""))
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine, case="medium"):
                high = self.review(engine, 0, "--base-ref", "HEAD~1", threshold="high")
                self.assertFalse(high["metadata"]["has_blocking"])
                medium = self.review(engine, 1, "--base-ref", "HEAD~1", threshold="medium")
                self.assertEqual(medium["comments"], [])
                self.assertIn("SOL-007", medium["body"])

    def test_old_high_in_another_file_does_not_mask_or_reblock(self):
        guard = "        let (_pda, _canonical) = Pubkey::find_program_address(&[b\"vault\"], &_ctx.program_id);\n"
        safe = """use anchor_lang::prelude::*;
#[program]
pub mod pda_safe {
    use super::*;
    pub fn derive(_ctx: Context<UpdateBal>, bump: u8) -> Result<()> {
        let (_pda, _canonical) = Pubkey::find_program_address(&[b"vault"], &_ctx.program_id);
        let _again = Pubkey::create_program_address(&[b"vault", &[bump]], &_ctx.program_id).unwrap();
        Ok(())
    }
}
#[derive(Accounts)]
pub struct UpdateBal<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
"""
        other = self.repo / "my vault/other.rs"
        other.write_text((ROOT / "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs").read_text())
        self.commit(safe)
        self.commit(safe.replace(guard, ""))
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, 1, "--base-ref", "HEAD~1")
                self.assertEqual(payload["comments"], [])
                self.assertIn("SOL-005", payload["body"])
                self.assertEqual(payload["metadata"]["rust_new_findings_outside_diff"], 1)

    def test_shifted_suppression_is_not_a_new_block(self):
        arith = (ROOT / "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs").read_text()
        (self.repo / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["my vault"]\n[profile.release]\noverflow-checks = true\n')
        (self.repo / "my vault/Cargo.toml").write_text('[package]\nname = "vault"\nversion = "0.1.0"\n')
        self.file.write_text("// note\n" + arith)
        self.command("git", "add", "my vault", "Cargo.toml")
        self.command("git", "-c", "user.name=Tests", "-c", "user.email=test@example.org", "commit", "-qm", "test")
        self.commit(arith)
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, 0, "--base-ref", "HEAD~1")
                self.assertIn("SOL-003 suppressed", payload["body"])
                self.assertFalse(payload["metadata"]["has_blocking"])
                self.assertEqual(payload["metadata"]["rust_new_suppressions_outside_diff"], 0)
                self.assertEqual(payload["comments"], [])

    def test_changed_high_line_still_gets_an_inline_comment(self):
        arith = (ROOT / "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs").read_text()
        self.commit(arith.replace("-= amount", "= amount"))
        self.commit(arith)
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, 1, "--base-ref", "HEAD~1")
                self.assertTrue(any("SOL-003" in comment["body"] for comment in payload["comments"]))

    def test_patch_that_disagrees_with_base_is_rejected(self):
        self.commit(SOURCE)
        self.commit(SOURCE.replace(ATTR, ""))
        (self.repo / "diff").write_text(
            "diff --git a/x.rs b/x.rs\n--- a/x.rs\n+++ b/x.rs\n@@ -1 +1 @@\n-a\n+b\n")
        rejected = subprocess.run(
            [sys.executable, ROOT / "pr_comment_bot.py", "my vault", "--dry-run",
             "--diff-file", "diff", "--base-ref", "HEAD~1"],
            cwd=self.repo, env=self.env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(rejected.returncode, 2)
        self.assertEqual(rejected.stdout, "")
        self.assertIn("Patch does not match the selected base and HEAD", rejected.stderr)
