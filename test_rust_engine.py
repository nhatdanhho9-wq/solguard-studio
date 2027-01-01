#!/usr/bin/env python3
"""End-to-end tests for the compiled Rust syn 2.0 SolGuard AST engine (`solguard-ast`)."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

import auditor
from benchmark.run_benchmark import load_cases
from rust_engine_bridge import (
    audit_source_with_rust_engine,
    audit_with_rust_engine,
    extract_account_graph,
    find_rust_engine_bin,
    get_rust_engine_rules,
)

ROOT = pathlib.Path(__file__).resolve().parent


class TestSolGuardRustAstEngine(unittest.TestCase):
    def test_binary_exists_and_rules_catalog_has_13_rules(self):
        bin_path = find_rust_engine_bin()
        self.assertIsNotNone(bin_path, "Compiled solguard-ast binary not found")
        rules = get_rust_engine_rules()
        self.assertEqual(len(rules), 13)
        rule_ids = [r["rule_id"] for r in rules]
        self.assertEqual(rule_ids, [f"SOL-{i:03d}" for i in range(1, 14)])

    def test_close_vault_ownership_preview_matches_editor(self):
        from patch_suggester import suggest_patch
        source = auditor.SAMPLE_VULNERABLE_VAULT
        for sample in (source, source.replace("    #[account(mut)]\n    pub vault", "    #[account(mut)] pub vault")):
            findings = audit_source_with_rust_engine(sample, "vault.rs")["findings"]
            close, = [f for f in findings if f["rule_id"] == "SOL-002" and "CloseVault.vault" in f["title"]]
            edit = suggest_patch(sample, close)
            added = [line[1:] for line in close["fix_preview"].splitlines()
                     if line.startswith("+") and not line.startswith("+++")]
            self.assertEqual(added, edit["patched_lines"])
            self.assertEqual(close["confidence"], "MEDIUM")
            self.assertIn(f"@@ -{edit['start_line']},1 ", close["fix_preview"])

    def test_ownership_preview_does_not_bind_a_field_to_itself(self):
        source = auditor.SAMPLE_VULNERABLE_VAULT
        prefix, close = source.split("pub struct CloseVault")
        sample = prefix + "pub struct CloseVault" + close.replace("pub vault:", "pub authority:")
        findings = audit_source_with_rust_engine(sample, "vault.rs")["findings"]
        item, = [f for f in findings if f["rule_id"] == "SOL-002" and f["line"] == 48]
        self.assertFalse(item["fix_preview"])
        self.assertEqual(item["confidence"], "LOW")

    def test_vulnerable_vs_secure_vault_with_attack_path_and_diffs(self):
        vuln = audit_source_with_rust_engine(auditor.SAMPLE_VULNERABLE_VAULT, "vulnerable_vault.rs")
        self.assertEqual(vuln["engine"], "solguard-ast-rust-syn-2.0")
        rids = {f["rule_id"] for f in vuln["findings"]}
        for expected in ("SOL-001", "SOL-002", "SOL-003", "SOL-004", "SOL-006", "SOL-007"):
            self.assertIn(expected, rids)
        self.assertLessEqual(vuln["security_score"], 20)
        self.assertEqual(vuln["grade"], "F")
        for f in vuln["findings"]:
            self.assertIn("--- a/vulnerable_vault.rs", f["fix_preview"])
            self.assertIn("+++ b/vulnerable_vault.rs", f["fix_preview"])
            self.assertTrue(f["attack_path"]["exploit_steps"])
            self.assertTrue(f["attack_path"]["missing_constraint"])

        sec = audit_source_with_rust_engine(auditor.SAMPLE_SECURE_VAULT, "secure_vault.rs")
        self.assertEqual(sec["total_findings"], 0, sec["findings"])
        self.assertEqual(sec["security_score"], 100)
        self.assertEqual(sec["grade"], "A+")

    def test_account_graph_extraction(self):
        graph = extract_account_graph({"secure_vault.rs": auditor.SAMPLE_SECURE_VAULT})
        struct_names = [s["name"] for s in graph["structs"]]
        self.assertEqual(struct_names, ["Withdraw", "CloseVault"])
        ix_names = [ix["name"] for ix in graph["instructions"]]
        self.assertEqual(ix_names, ["withdraw", "close_vault"])
        edge_kinds = {e["kind"] for e in graph["edges"]}
        self.assertIn("has_one", edge_kinds)
        self.assertIn("close", edge_kinds)
        self.assertIn("seed_ref", edge_kinds)

    def test_v2_new_rules_sol011_sol012_sol013(self):
        src = r'''
use anchor_lang::prelude::*;
use std::ops::DerefMut;

#[program]
pub mod v2_new_rules {
    use super::*;
    pub fn update_pair(ctx: Context<UpdatePair>, a: u64, b: u64) -> Result<()> {
        let user_a = &mut ctx.accounts.user_a;
        let user_b = &mut ctx.accounts.user_b;
        user_a.data = a;
        user_b.data = b;
        Ok(())
    }

    pub fn manual_init(ctx: Context<ManualInit>) -> Result<()> {
        let mut st = State::try_from_slice(&ctx.accounts.state.data.borrow()).unwrap();
        st.authority = ctx.accounts.authority.key();
        let mut storage = ctx.accounts.state.try_borrow_mut_data()?;
        st.serialize(storage.deref_mut()).unwrap();
        Ok(())
    }

    pub fn read_rent(ctx: Context<ReadRent>) -> Result<()> {
        msg!("{}", ctx.accounts.rent.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct UpdatePair<'info> {
    pub user_a: Account<'info, PairUser>,
    pub user_b: Account<'info, PairUser>,
}

#[derive(Accounts)]
pub struct ManualInit<'info> {
    /// CHECK: raw account info
    pub state: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct ReadRent<'info> {
    /// CHECK: raw rent sysvar
    pub rent: AccountInfo<'info>,
}

#[account]
pub struct PairUser { pub data: u64 }
'''
        res = audit_source_with_rust_engine(src, "v2_new_rules.rs")
        rids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("SOL-011", rids, res["findings"])
        self.assertIn("SOL-012", rids, res["findings"])
        self.assertIn("SOL-013", rids, res["findings"])

    def test_pinned_spl_cpi_matches_python_on_sealevel_secure_cpi(self):
        root = ROOT / "benchmark" / "cases" / "sealevel_attacks"
        secure = (root / "5-arbitrary-cpi__secure" / "src" / "lib.rs").read_text(encoding="utf-8")
        insecure = (root / "5-arbitrary-cpi__insecure" / "src" / "lib.rs").read_text(encoding="utf-8")
        owner = (root / "2-owner-checks__insecure" / "src" / "lib.rs").read_text(encoding="utf-8")
        data = (root / "1-account-data-matching__secure" / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertEqual(audit_source_with_rust_engine(secure, "secure.rs")["findings"], [])
        insecure_rules = {f["rule_id"] for f in audit_source_with_rust_engine(insecure, "insecure.rs")["findings"]}
        self.assertTrue({"SOL-001", "SOL-004", "SOL-007"} <= insecure_rules)
        self.assertEqual(
            {f["rule_id"] for f in audit_source_with_rust_engine(owner, "owner.rs")["findings"]},
            {"SOL-007"},
        )
        self.assertEqual(
            {f["rule_id"] for f in audit_source_with_rust_engine(data, "data.rs")["findings"]},
            {"SOL-007"},
        )

    def test_release_overflow_checks_suppress_sol003_on_disk(self):
        src = """use anchor_lang::prelude::*;
#[program]
pub mod arith {
    use super::*;
    pub fn withdraw(ctx: Context<W>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance -= amount;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct W<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            prog = root / "programs" / "vault" / "src"
            prog.mkdir(parents=True)
            (root / ".git").mkdir()
            (root / "Cargo.toml").write_text(
                "[workspace]\nmembers = [\"programs/*\"]\n\n[profile.release]\noverflow-checks = true\n",
                encoding="utf-8",
            )
            (prog / "lib.rs").write_text(src, encoding="utf-8")
            report = audit_with_rust_engine(str(root / "programs"))
            self.assertEqual(report["findings"], [])
            self.assertTrue(report.get("release_overflow_checks"))
            self.assertGreaterEqual(report.get("sol003_suppressed", 0), 1)
            (root / "Cargo.toml").write_text(
                "[workspace]\nmembers = [\"programs/*\"]\n\n[profile.release]\noverflow-checks = false\n",
                encoding="utf-8",
            )
            flagged = audit_with_rust_engine(str(root / "programs"))
            self.assertIn("SOL-003", {f["rule_id"] for f in flagged["findings"]})
            self.assertNotIn("release_overflow_checks", flagged)

    def test_cli_sarif_diff_and_fail_on_exit_codes(self):
        bin_path = find_rust_engine_bin()
        assert bin_path is not None
        vuln_case = ROOT / "benchmark" / "cases" / "solguard_extended" / "sol003_unchecked_arithmetic__insecure"
        clean_case = ROOT / "benchmark" / "cases" / "solguard_extended" / "sol003_unchecked_arithmetic__secure"

        p_fail = subprocess.run(
            [bin_path, "scan", str(vuln_case), "--format", "text", "--fix-preview", "--fail-on", "high"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(p_fail.returncode, 1)
        self.assertIn("SOL-003", p_fail.stdout)
        self.assertIn("Patch Preview:", p_fail.stdout)

        p_pass = subprocess.run(
            [bin_path, "scan", str(clean_case), "--format", "sarif", "--fail-on", "high"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(p_pass.returncode, 0)
        sarif = json.loads(p_pass.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 13)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_labeled_cases_match_python_rules(self):
        cases = load_cases(ROOT / "benchmark" / "cases")
        self.assertEqual(len(cases), 92)
        for case in cases:
            with self.subTest(suite=case["suite"], case=case["case_id"]):
                path = case["_case_dir"]
                rust = audit_with_rust_engine(path)
                python = auditor.audit_anchor_project(path)
                self.assertTrue(rust["files_scanned"])
                self.assertEqual(
                    {f["rule_id"] for f in rust["findings"]},
                    {f["rule_id"] for f in python["findings"]},
                )

    def test_real_corpus_111_files_low_noise_and_genuine_hits(self):
        rc_dir = ROOT / "benchmark_sandbox" / "real_corpus"
        if not rc_dir.is_dir():
            self.skipTest("real_corpus not present")
        res = audit_with_rust_engine(str(rc_dir), fmt="json")
        self.assertEqual(len(res["files_scanned"]), 111)
        self.assertLessEqual(res["total_findings"], 8, res["findings"])
        hits = {(f["rule_id"], f["line"]) for f in res["findings"] if str(f["file"]).endswith("set_authority.rs")}
        self.assertIn(("SOL-008", 87), hits)
        self.assertIn(("SOL-008", 89), hits)

    def test_inline_attr_and_compact_arith_fix_previews(self):
        src = r'''
use anchor_lang::prelude::*;
#[program]
pub mod m {
    use super::*;
    pub fn f(ctx: Context<U>, d: u64) -> Result<()> { ctx.accounts.vault.balance /= d; Ok(()) }
}
#[derive(Accounts)]
pub struct U<'info> {
    #[account(mut)] pub vault: Account<'info, V>,
    #[account(mut, has_one = authority)] pub a: Account<'info, Pair>,
    #[account(mut, has_one = authority)] pub b: Account<'info, Pair>,
    #[account(mut)] pub rent: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
#[account]
pub struct V { pub authority: Pubkey, pub balance: u64 }
#[account]
pub struct Pair { pub authority: Pubkey, pub data: u64 }
'''
        res = audit_source_with_rust_engine(src, "inline.rs")
        by_rule = {f["rule_id"]: f["fix_preview"] for f in res["findings"]}
        self.assertIn("SOL-002", by_rule)
        self.assertEqual(by_rule["SOL-002"].count("#[account("), 2, by_rule["SOL-002"])
        self.assertIn("has_one = authority)] pub vault:", by_rule["SOL-002"])
        self.assertIn("SOL-011", by_rule)
        self.assertEqual(by_rule["SOL-011"].count("#[account("), 2, by_rule["SOL-011"])
        self.assertIn("constraint = a.key() != b.key()", by_rule["SOL-011"])
        self.assertIn("SOL-013", by_rule)
        self.assertIn("#[account(mut)] pub rent: Sysvar<'info, Rent>,", by_rule["SOL-013"])
        self.assertIn("SOL-003", by_rule)
        self.assertIn(
            "{ ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_div(d).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?; Ok(()) }",
            by_rule["SOL-003"],
        )


if __name__ == "__main__":
    unittest.main()
