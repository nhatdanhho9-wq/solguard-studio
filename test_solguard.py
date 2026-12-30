#!/usr/bin/env python3
"""Unit tests for SolGuard Anchor Static Auditor and Solana RPC Security Evaluator."""
import os
import pathlib
import shutil
import tempfile
import unittest

from auditor import (
    VALIDATION_RE,
    _has_constraint,
    _is_signer_enforced,
    audit_anchor_project,
    audit_anchor_source,
    SAMPLE_VULNERABLE_VAULT,
    SAMPLE_SECURE_VAULT,
)
from rpc_inspector import evaluate_account_security
from rust_ast import extract_cpi_calls, extract_functions, parse_source, scan_project_dir


COMMENT_STRING_SAFE_SRC = r"""
// pub authority: AccountInfo<'info>,
// vault.balance = vault.balance - amount;
// create_program_address(&[b"vault"], pid)
// CpiContext::new_with_signer(program, accounts, &[&[bump]])
// lamports.borrow_mut() = 0; seeds = [b"vault"]; TransferHook; PermanentDelegate; mint_to(...)
/* vault.total_withdrawn = vault.total_withdrawn + amount; transfer_hook::PermanentDelegate {} */
pub fn harmless(ctx: Context<Safe>) -> Result<()> {
    let note = "vault.balance = vault.balance - amount; create_program_address(...) mint_to(...) TransferHook";
    let _ = (ctx, note);
    Ok(())
}

#[derive(Accounts)]
pub struct Safe<'info> {
    #[account(mut, seeds = [b"safe", authority.key().as_ref()], bump = vault.bump, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
"""

TOKEN2022_SRC = r"""
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct MintTokens<'info> {
    #[account(mut)]
    pub mint: AccountInfo<'info>,
    pub authority: Signer<'info>,
    pub token_program: UncheckedAccount<'info>,
}

pub fn mint_tokens(ctx: Context<MintTokens>, amount: u64) -> Result<()> {
    spl_token_2022::extension::transfer_hook::mint_to(ctx, amount)?;
    Ok(())
}

pub fn configure_hook() -> Result<()> {
    let config = transfer_hook::TransferHook { authority: hook_authority };
    let _ = config;
    Ok(())
}
"""

CPI_SIGNER_SRC = r"""
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct Proxy<'info> {
    pub authority: Signer<'info>,
    pub token_program: UncheckedAccount<'info>,
}

pub fn proxy_sign(ctx: Context<Proxy>, bump: u8) -> Result<()> {
    let seeds = &[b"pda", &[bump]];
    let cpi = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer { from: ctx.accounts.a.to_account_info() },
        &[&seeds[..]],
    );
    token::transfer(cpi, 1)?;
    Ok(())
}
"""

PDA_COLLISION_SRC = r"""
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct First<'info> {
    #[account(mut, seeds = [b"pool"])]
    pub pool_a: Account<'info, PoolState>,
}

#[derive(Accounts)]
pub struct Second<'info> {
    #[account(mut, seeds = [b"pool"])]
    pub pool_b: Account<'info, PoolState>,
}
"""


class TestSolGuard(unittest.TestCase):
    def test_vulnerable_vault_detects_all_critical_and_high_bugs(self):
        res = audit_anchor_source(SAMPLE_VULNERABLE_VAULT, "vulnerable_vault.rs")
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("SOL-001", rule_ids)
        self.assertIn("SOL-002", rule_ids)
        self.assertIn("SOL-003", rule_ids)
        self.assertIn("SOL-004", rule_ids)
        self.assertIn("SOL-006", rule_ids)
        self.assertLessEqual(res["security_score"], 20)
        self.assertEqual(res["grade"], "F")

    def test_secure_vault_passes_clean_100(self):
        res = audit_anchor_source(SAMPLE_SECURE_VAULT, "secure_vault.rs")
        self.assertEqual(res["total_findings"], 0, f"Unexpected findings: {res['findings']}")
        self.assertEqual(res["security_score"], 100)
        self.assertEqual(res["grade"], "A+")

    def test_non_canonical_pda_rule(self):
        src = "pub fn bad_pda() { let pda = Pubkey::create_program_address(&[b\"s\", &[bump]], pid).unwrap(); }"
        res = audit_anchor_source(src, "pda.rs")
        self.assertTrue(any(f["rule_id"] == "SOL-005" for f in res["findings"]))

    def test_rpc_evaluator_immutable_vs_active_mint(self):
        bonk_val = {
            "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "executable": False,
            "lamports": 1461600,
            "data": {"parsed": {"type": "mint", "info": {"decimals": 5, "supply": "8800000000000000000", "mintAuthority": None, "freezeAuthority": None}}},
        }
        r_bonk = evaluate_account_security("DezX...", bonk_val, 320000000, "mainnet", 42)
        self.assertEqual(r_bonk["security_score"], 100)
        self.assertEqual(r_bonk["grade"], "A+")

        usdc_val = {
            "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "executable": False,
            "lamports": 3000000,
            "data": {"parsed": {"type": "mint", "info": {"decimals": 6, "supply": "8139245501566771", "mintAuthority": "BJE5MM...", "freezeAuthority": "7dGbd2..."}}},
        }
        r_usdc = evaluate_account_security("EPjF...", usdc_val, 320000000, "mainnet", 55)
        self.assertEqual(r_usdc["security_score"], 50)
        self.assertEqual(r_usdc["grade"], "C")

    def test_comments_and_strings_never_trigger_false_positives(self):
        res = audit_anchor_source(COMMENT_STRING_SAFE_SRC, "safe.rs")
        self.assertEqual(res["total_findings"], 0, f"False positives: {res['findings']}")
        self.assertEqual(res["security_score"], 100)

    def test_check_doc_comment_suppresses_unchecked_finding(self):
        src = """#[derive(Accounts)]
pub struct ReadOnly<'info> {
    /// CHECK: owner and key are validated against the expected oracle program
    pub oracle_feed: AccountInfo<'info>,
}
"""
        res = audit_anchor_source(src, "oracle.rs")
        self.assertEqual(res["total_findings"], 0, f"Unexpected findings: {res['findings']}")

    def test_sol008_token2022_dangerous_extension_and_unvalidated_program(self):
        res = audit_anchor_source(TOKEN2022_SRC, "token2022.rs")
        t2022 = [f for f in res["findings"] if f["rule_id"] == "SOL-008"]
        self.assertTrue(t2022)
        self.assertTrue(any("TransferHook" in f["title"] for f in t2022))
        self.assertTrue(any("mint_to" in f["title"] for f in t2022))

    def test_sol009_cpi_signer_propagation(self):
        res = audit_anchor_source(CPI_SIGNER_SRC, "proxy.rs")
        sol009 = [f for f in res["findings"] if f["rule_id"] == "SOL-009"]
        self.assertTrue(sol009)
        self.assertTrue(any("unchecked target program" in f["root_cause"] for f in sol009))
        self.assertTrue(any("user-controlled signer seed" in f["root_cause"] for f in sol009))
        self.assertFalse(any(f["rule_id"] == "SOL-009" for f in audit_anchor_source(SAMPLE_SECURE_VAULT)["findings"]))

    def test_sol010_pda_missing_bump_and_unscoped_collision(self):
        res = audit_anchor_source(PDA_COLLISION_SRC, "pda.rs")
        sol010 = [f for f in res["findings"] if f["rule_id"] == "SOL-010"]
        self.assertTrue(any("Canonical `bump`" in f["title"] for f in sol010))
        self.assertTrue(any("Seed Collision" in f["title"] for f in sol010))
        self.assertFalse(any(f["rule_id"] == "SOL-010" for f in audit_anchor_source(SAMPLE_SECURE_VAULT)["findings"]))

    def test_rust_ast_structural_extraction(self):
        parsed = parse_source(SAMPLE_SECURE_VAULT, "secure.rs")
        self.assertEqual([s["name"] for s in parsed["accounts_structs"]], ["Withdraw", "CloseVault"])
        vault = parsed["accounts_structs"][0]["fields"][0]
        self.assertEqual(vault["name"], "vault")
        self.assertEqual(vault["ty"], "Account<'info, VaultState>")
        self.assertEqual(vault["attrs"][0]["kv"]["bump"], "vault.bump")
        self.assertEqual(vault["attrs"][0]["kv"]["has_one"], "authority")
        self.assertIn("authority.key().as_ref()", vault["attrs"][0]["kv"]["seeds"])
        funcs = extract_functions(SAMPLE_SECURE_VAULT)
        self.assertEqual([f["name"] for f in funcs], ["withdraw", "close_vault"])
        self.assertEqual(funcs[0]["params"], [
            {"name": "ctx", "ty": "Context<Withdraw>"},
            {"name": "amount", "ty": "u64"},
        ])
        self.assertEqual(funcs[0]["start_line"], 10)
        self.assertEqual(funcs[0]["end_line"], 34)
        self.assertTrue(any(c["kind"] == "CpiContext::new_with_signer" for c in extract_cpi_calls(SAMPLE_SECURE_VAULT)))

    def test_multifile_cross_module_scanning(self):
        tmp = tempfile.mkdtemp(prefix="solguard_f01_")
        try:
            state_dir = os.path.join(tmp, "programs", "vault", "src")
            ix_dir = os.path.join(state_dir, "instructions")
            os.makedirs(ix_dir)
            with open(os.path.join(state_dir, "state.rs"), "w", encoding="utf-8") as f:
                f.write(PDA_COLLISION_SRC)
            with open(os.path.join(ix_dir, "mint.rs"), "w", encoding="utf-8") as f:
                f.write(TOKEN2022_SRC)
            scanned = scan_project_dir(tmp)
            self.assertEqual(len(scanned), 2)
            res = audit_anchor_project(tmp)
            self.assertEqual(len(res["files_scanned"]), 2)
            rule_ids = {f["rule_id"] for f in res["findings"]}
            self.assertIn("SOL-008", rule_ids)
            self.assertIn("SOL-010", rule_ids)
            self.assertTrue(any("Seed Collision" in f["title"] for f in res["findings"]))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_audit_anchor_project_input_forms(self):
        files = {"state.rs": PDA_COLLISION_SRC, "ix.rs": TOKEN2022_SRC}
        by_dict = audit_anchor_project(files)
        by_list = audit_anchor_project([{"filename": k, "source": v} for k, v in files.items()])
        by_tuples = audit_anchor_project(list(files.items()))
        self.assertEqual(by_dict["total_findings"], by_list["total_findings"])
        self.assertEqual(by_dict["security_score"], by_tuples["security_score"])
        self.assertEqual(by_dict["files_scanned"], ["state.rs", "ix.rs"])

    def test_secure_vault_multifile_scores_100(self):
        head, tail = SAMPLE_SECURE_VAULT.split("#[derive(Accounts)]", 1)
        res = audit_anchor_project({"lib.rs": head, "context.rs": "#[derive(Accounts)]" + tail})
        self.assertEqual(res["total_findings"], 0, f"Unexpected findings: {res['findings']}")
        self.assertEqual(res["security_score"], 100)
        self.assertEqual(res["grade"], "A+")

    def test_all_ten_rules_detected_across_corpus(self):
        corpus = {
            "vault.rs": SAMPLE_VULNERABLE_VAULT + "\npub fn bad_pda() { let _ = Pubkey::create_program_address(&[b\"s\", &[bump]], pid).unwrap(); }\n",
            "token2022.rs": TOKEN2022_SRC + "\n" + CPI_SIGNER_SRC + "\n" + PDA_COLLISION_SRC,
        }
        res = audit_anchor_project(corpus)
        rule_ids = {f["rule_id"] for f in res["findings"]}
        expected = {f"SOL-{i:03d}" for i in range(1, 11)}
        self.assertEqual(expected - rule_ids, set(), f"Missing rules: {expected - rule_ids}")
        self.assertEqual(res["security_score"], 0)
        self.assertEqual(res["grade"], "F")


    def test_token2022_program_validation_and_crlf_offsets(self):
        safe = """#[derive(Accounts)]
pub struct Mint<'info> {
    pub token_program: Program<'info, Token2022>,
}
pub fn mint(ctx: Context<Mint>) -> Result<()> {
    let _ = ctx;
    Ok(())
}
pub fn call_mint() {
    spl_token_2022::mint_to(ctx, 1)?;
}
"""
        self.assertFalse(any(f["rule_id"] == "SOL-008" for f in audit_anchor_source(safe)["findings"]))
        self.assertTrue(any(c["kind"] == "mint_to" for c in extract_cpi_calls(safe)))

        mixed = safe.replace("Program<'info, Token2022>", "Program<'info, Token>")
        self.assertTrue(any(f["rule_id"] == "SOL-008" for f in audit_anchor_source(mixed)["findings"]))

        crlf = ("// header\r\n" * 4) + CPI_SIGNER_SRC.replace("\n", "\r\n")
        res = audit_anchor_source(crlf, "crlf.rs")
        sol009 = [f for f in res["findings"] if f["rule_id"] == "SOL-009"]
        self.assertTrue(sol009)
        self.assertEqual(res["lines_scanned"], len(crlf.splitlines()))
        self.assertTrue(all(1 <= f["line"] <= res["lines_scanned"] for f in sol009))

    def test_distinct_unscoped_pda_seeds_and_escaped_byte_strings_no_false_positive(self):
        src = r'''
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct InitConfig<'info> {
    #[account(mut, seeds = [b"config"], bump = config.bump)]
    pub config: Account<'info, ConfigState>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct InitTreasury<'info> {
    #[account(mut, seeds = [b"treasury"], bump = treasury.bump)]
    pub treasury: Account<'info, TreasuryState>,
    pub authority: Signer<'info>,
}

pub fn note_only<'info>(ctx: Context<'_, '_, '_, 'info, InitConfig<'info>>) -> Result<()> {
    let raw = b"vault.balance = vault.balance - amount; \"quoted\"";
    let _ = (ctx, raw);
    Ok(())
}
'''
        res = audit_anchor_source(src, "singletons.rs")
        self.assertEqual(res["total_findings"], 0, f"Unexpected findings: {res['findings']}")
        funcs = extract_functions(src)
        self.assertEqual([f["name"] for f in funcs], ["note_only"])

    def test_multifile_struct_scoped_isolation_and_permanent_delegate(self):
        # Secure vault alongside vulnerable proxy & token-2022 must NOT poison secure vault's token_program
        res = audit_anchor_project({
            "secure.rs": SAMPLE_SECURE_VAULT,
            "proxy.rs": CPI_SIGNER_SRC,
            "delegate.rs": """
#[derive(Accounts)]
pub struct BadDelegate<'info> {
    pub token_program: UncheckedAccount<'info>,
}
pub fn setup_delegate<'info>(ctx: Context<'_, '_, '_, 'info, BadDelegate<'info>>) -> Result<()> {
    spl_token_2022::extension::initialize_permanent_delegate(ctx.accounts.token_program.key)?;
    spl_token_2022::transfer_checked(ctx, 10, 6)?;
    Ok(())
}
""",
        })
        secure_findings = [f for f in res["findings"] if f["file"] == "secure.rs"]
        self.assertEqual(secure_findings, [], f"Cross-file poisoning on secure.rs: {secure_findings}")
        delegate_rules = [f for f in res["findings"] if f["file"] == "delegate.rs" and f["rule_id"] == "SOL-008"]
        self.assertTrue(any("PermanentDelegate" in f["title"] for f in delegate_rules))
        self.assertTrue(any("transfer_checked" in f["title"] for f in delegate_rules))
        proxy_rules = [f for f in res["findings"] if f["file"] == "proxy.rs" and f["rule_id"] == "SOL-009"]
        self.assertTrue(proxy_rules)

    def test_validation_macros_match_and_suppress_sol008(self):
        for macro_call in (
            "require!(ok, Err::Bad);",
            "assert!(ok);",
            "require_keys_eq!(a, b);",
            "require_eq!(a, b);",
            "require_neq!(a, b);",
            "assert_eq!(a, b);",
        ):
            self.assertIsNotNone(VALIDATION_RE.search(macro_call), f"Failed to match {macro_call}")
        validated_src = """
pub fn setup_hook(hook_authority: Pubkey, trusted: Pubkey) -> Result<()> {
    require_keys_eq!(hook_authority, trusted, HookError::Invalid);
    let _cfg = transfer_hook::TransferHook { authority: hook_authority };
    Ok(())
}
pub fn setup_delegate(delegate: Pubkey, expected: Pubkey) -> Result<()> {
    assert!(delegate == expected);
    let _del = permanent_delegate::PermanentDelegate { delegate };
    Ok(())
}
"""
        res = audit_anchor_source(validated_src, "validated_t2022.rs")
        self.assertEqual([f for f in res["findings"] if f["rule_id"] == "SOL-008"], [])
        comment_only_src = """
pub fn setup_hook_unvalidated(hook_authority: Pubkey) -> Result<()> {
    // require!(hook_authority == trusted);
    let _cfg = transfer_hook::TransferHook { authority: hook_authority };
    Ok(())
}
"""
        res_unval = audit_anchor_source(comment_only_src, "unvalidated_t2022.rs")
        self.assertTrue(any(f["rule_id"] == "SOL-008" for f in res_unval["findings"]))

    def test_signer_enforcement_blocks_kv_and_substring_bypass(self):
        self.assertFalse(_is_signer_enforced([], "Account<'info, SignerConfig>"))
        self.assertFalse(_is_signer_enforced([], "Account<'info, Signer>"))
        self.assertTrue(_is_signer_enforced([], "Signer<'info>"))
        self.assertTrue(_is_signer_enforced([], "Option<Signer<'info>>"))
        self.assertTrue(_is_signer_enforced([], "Box<Signer<'info>>"))
        self.assertTrue(_is_signer_enforced([], "anchor_lang::prelude::Signer<'info>"))
        self.assertTrue(_is_signer_enforced([{"flags": ["signer"], "kv": {}, "raw": "signer"}], "AccountInfo<'info>"))
        self.assertFalse(_is_signer_enforced([{"flags": ["mut"], "kv": {"has_one": "signer"}, "raw": "mut, has_one = signer"}], "AccountInfo<'info>"))
        src = """
#[derive(Accounts)]
pub struct BypassAttempts<'info> {
    /// CHECK: testing has_one = signer must not satisfy signer flag
    #[account(mut, has_one = signer)]
    pub authority: AccountInfo<'info>,
    /// CHECK: testing close = signer must not satisfy signer flag
    #[account(mut, close = signer)]
    pub admin: UncheckedAccount<'info>,
    /// CHECK: testing payer = signer must not satisfy signer flag
    #[account(init, payer = signer, space = 64)]
    pub owner: UncheckedAccount<'info>,
    /// CHECK: actual signer flag should pass SOL-001
    #[account(signer)]
    pub payer: AccountInfo<'info>,
}
"""
        res = audit_anchor_source(src, "signer_bypass.rs")
        sol001_titles = [f["title"] for f in res["findings"] if f["rule_id"] == "SOL-001"]
        self.assertEqual(len(sol001_titles), 3, f"Expected 3 SOL-001 findings, got: {sol001_titles}")
        self.assertTrue(any("authority" in t for t in sol001_titles))
        self.assertTrue(any("admin" in t for t in sol001_titles))
        self.assertTrue(any("owner" in t for t in sol001_titles))
        self.assertFalse(any("payer" in t for t in sol001_titles))

    def test_parsed_constraints_block_seed_literal_and_kv_value_bypass(self):
        self.assertFalse(_has_constraint([{"flags": [], "kv": {"seeds": '[b"bump"]'}, "raw": 'seeds = [b"bump"]'}], "bump"))
        self.assertFalse(_has_constraint([{"flags": ["mut"], "kv": {"close": "owner"}, "raw": "mut, close = owner"}], "owner"))
        self.assertFalse(_has_constraint([{"flags": [], "kv": {"seeds": '[b"address"]'}, "raw": 'seeds = [b"address"]'}], "address"))
        src = """
#[derive(Accounts)]
pub struct ConstraintBypass<'info> {
    #[account(seeds = [b"vault", user_bump.to_le_bytes().as_ref()])]
    pub vault_a: Account<'info, VaultState>,
    #[account(seeds = [b"bump"])]
    pub vault_b: Account<'info, VaultState>,
    #[account(mut, close = owner)]
    pub vault_c: Account<'info, VaultState>,
    #[account(mut)]
    pub vault_d: Account<'info, VaultState>,
    /// CHECK: seeds literal "address" must not satisfy address constraint
    #[account(seeds = [b"address"])]
    pub token_program: UncheckedAccount<'info>,
}
"""
        res = audit_anchor_source(src, "constraint_bypass.rs")
        sol010_titles = [f["title"] for f in res["findings"] if f["rule_id"] == "SOL-010"]
        self.assertTrue(any("vault_a" in t for t in sol010_titles), f"Missing SOL-010 for vault_a: {sol010_titles}")
        self.assertTrue(any("vault_b" in t for t in sol010_titles), f"Missing SOL-010 for vault_b: {sol010_titles}")
        sol002_titles = [f["title"] for f in res["findings"] if f["rule_id"] == "SOL-002"]
        # Anchor `close =` is a real lifecycle constraint (sealevel recommended close).
        # It must not count as has_one, and it must not itself raise SOL-002.
        # A bare `mut` account (vault_d) still must.
        self.assertFalse(any("vault_c" in t for t in sol002_titles), f"close= must not raise SOL-002: {sol002_titles}")
        self.assertTrue(any("vault_d" in t for t in sol002_titles), f"Missing SOL-002 for vault_d: {sol002_titles}")
        sol004_titles = [f["title"] for f in res["findings"] if f["rule_id"] == "SOL-004"]
        self.assertTrue(any("token_program" in t for t in sol004_titles), f"Missing SOL-004 for token_program: {sol004_titles}")

    def test_f05_real_world_safe_anchor_patterns_zero_false_positives(self):
        """Regression tests for real Paxos & Midas production Anchor idioms that previously caused FPs."""
        safe_real_world = r'''
use anchor_lang::prelude::*;
use anchor_spl::token_2022::{burn, transfer_checked, Burn, TransferChecked};
use anchor_spl::token_interface::{Mint, TokenAccount, TokenInterface};

// 1) SOL-007: /// CHECK: above multi-line #[account(...)] + SOL-002: address = ... + cross-account RBAC PDA
#[derive(Accounts)]
pub struct ApproveRedeem<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    /// CHECK:
    /// request user account validated by address constraint
    #[account(
        mut,
        address = redeem_request.user
    )]
    pub user_account: AccountInfo<'info>,

    #[account(
        mut,
        address = redeemer_vault.common_vault
    )]
    pub vault_common: Account<'info, VaultCommonState>,

    #[account(mut)]
    pub feed: Account<'info, FeedState>,

    #[account(address = feed.ac_role)]
    pub ac_role: Account<'info, AccessControlRoleState>,

    #[account(
        seeds = [b"role", ac_role.key().as_ref(), authority.key().as_ref()],
        bump,
    )]
    pub authority_ac_role: Account<'info, AccountAccessControlRoleState>,

    #[account(mut, seeds = [b"redeemer", vault_common.key().as_ref()], bump)]
    pub redeemer_vault: Account<'info, RedeemerVaultState>,
}

// 2) SOL-001: immutable documented UncheckedAccount used solely as PDA seed lookup key alongside Signer
//    + SOL-004: raw invoke_signed executing spl_token_2022::instruction with typed Interface<TokenInterface>
#[derive(Accounts)]
pub struct PaxosMint<'info> {
    pub payer: Signer<'info>,
    /// CHECK: PDA seed lookup key for minter state
    #[account()]
    pub minter_authority: UncheckedAccount<'info>,
    #[account(
        mut,
        has_one = minter_authority,
        seeds = [b"minter", minter_authority.key().as_ref()],
        bump = minter.bump,
    )]
    pub minter: Account<'info, Minter>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn paxos_mint(ctx: Context<PaxosMint>, amount: u64, decimals: u8) -> Result<()> {
    let signer_seeds: &[&[&[u8]]] = &[&[b"minter", ctx.accounts.minter_authority.key.as_ref(), &[ctx.accounts.minter.bump]]];
    let ix = spl_token_2022::instruction::mint_to_checked(
        ctx.accounts.token_program.to_account_info().key,
        ctx.accounts.minter.to_account_info().key,
        ctx.accounts.minter.to_account_info().key,
        ctx.accounts.minter.to_account_info().key,
        &[ctx.accounts.minter.to_account_info().key],
        amount,
        decimals,
    )?;
    anchor_lang::solana_program::program::invoke_signed(&ix, &[], signer_seeds)?;
    Ok(())
}

// 3) SOL-006: modern assign(&system_program.key()) + realloc(0, false) safe closure
pub fn safe_close(
    acc_to_close: &mut AccountInfo<'_>,
    receiver: &mut AccountInfo<'_>,
    system_program: &Program<System>,
) -> Result<()> {
    let account = acc_to_close.to_account_info();
    **receiver.lamports.borrow_mut() = receiver.lamports().checked_add(account.lamports()).unwrap();
    **account.lamports.borrow_mut() = 0;
    account.assign(&system_program.key());
    account.realloc(0, false)?;
    Ok(())
}

// 4) SOL-008 + SOL-009: helper fn with &Interface<TokenInterface>, borrowed &[u8] seed + Pubkey::find_program_address
pub fn transfer_helper<'info>(
    vault_common: &Pubkey,
    vault_seed: &[u8],
    token_program: &Interface<'info, TokenInterface>,
    mint: &Box<InterfaceAccount<'info, Mint>>,
    authority: &AccountInfo<'info>,
    from: &Box<InterfaceAccount<'info, TokenAccount>>,
    to: &Box<InterfaceAccount<'info, TokenAccount>>,
    amount: u64,
) -> Result<()> {
    let (_, vault_pda_bump_seed) =
        Pubkey::find_program_address(&[vault_seed, vault_common.as_ref()], &crate::ID);
    transfer_checked(
        CpiContext::new_with_signer(
            token_program.to_account_info(),
            TransferChecked {
                authority: authority.to_account_info(),
                mint: mint.to_account_info(),
                from: from.to_account_info(),
                to: to.to_account_info(),
            },
            &[&[vault_seed, vault_common.as_ref(), &[vault_pda_bump_seed]]],
        ),
        amount,
        mint.decimals,
    )?;
    Ok(())
}

// 5) SOL-009: snake_case bump identifier `vault_pda_bump_seed` derived via find_program_address
#[derive(Accounts)]
pub struct BurnWithPda<'info> {
    pub authority: Signer<'info>,
    #[account(seeds = [b"ta", token_authority.base_seed.as_ref()], bump)]
    pub token_authority: Account<'info, TokenAuthorityState>,
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn burn_with_pda(ctx: Context<BurnWithPda>, amount: u64) -> Result<()> {
    let (_, vault_pda_bump_seed) = Pubkey::find_program_address(
        &[b"ta", ctx.accounts.token_authority.base_seed.as_ref()],
        &crate::ID,
    );
    burn(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Burn {
                authority: ctx.accounts.token_authority.to_account_info(),
                mint: ctx.accounts.token_authority.to_account_info(),
                from: ctx.accounts.token_authority.to_account_info(),
            },
            &[&[b"ta", ctx.accounts.token_authority.base_seed.as_ref(), &[vault_pda_bump_seed]]],
        ),
        amount,
    )?;
    Ok(())
}
'''
        res = audit_anchor_source(safe_real_world, "real_world_safe.rs")
        self.assertEqual(res["total_findings"], 0, f"Unexpected FPs on safe real-world patterns: {res['findings']}")
        self.assertEqual(res["security_score"], 100)

    def test_f05_hardening_does_not_allow_seed_string_or_shadow_bypasses(self):
        """Ensure string literals in seeds or shadowed raw invoke instructions cannot bypass SOL-001/002/004."""
        bypass_src = r'''
use anchor_lang::prelude::*;

#[derive(Accounts)]
pub struct StringSeedBypass<'info> {
    pub payer: Signer<'info>,
    /// CHECK: literal "authority" in seeds must NOT suppress SOL-001
    pub authority: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    #[account(seeds = [b"vault", b"authority", payer.key().as_ref()], bump)]
    pub decoy: Account<'info, DecoyState>,
    pub token_program: UncheckedAccount<'info>,
}

pub fn spoofed_raw_invoke(ctx: Context<StringSeedBypass>) -> Result<()> {
    let ix = spl_token_2022::instruction::mint_to_checked(
        ctx.accounts.token_program.to_account_info().key,
        ctx.accounts.vault.to_account_info().key,
        ctx.accounts.vault.to_account_info().key,
        ctx.accounts.vault.to_account_info().key,
        &[],
        1,
        6,
    )?;
    anchor_lang::solana_program::program::invoke(&ix, &[])?;
    Ok(())
}
'''
        res = audit_anchor_source(bypass_src, "bypass_guard.rs")
        rule_ids = {f["rule_id"] for f in res["findings"]}
        self.assertIn("SOL-001", rule_ids)
        self.assertIn("SOL-002", rule_ids)
        self.assertIn("SOL-004", rule_ids)

    def test_f05_sol001_structural_pda_lookup_positive_and_adversarial_negatives(self):
        # Positive: immutable PDA lookup key alongside distinct Signer + canonical sibling PDA seeds+bump
        safe_src = r'''
#[derive(Accounts)]
pub struct LookupSafe<'info> {
    pub admin: Signer<'info>,
    /// CHECK: PDA seed key only
    pub minter_authority: UncheckedAccount<'info>,
    #[account(mut, has_one = admin, seeds = [b"minter", minter_authority.key().as_ref()], bump = minter.bump)]
    pub minter: Account<'info, Minter>,
}
'''
        res_safe = audit_anchor_source(safe_src, "sol001_safe.rs")
        self.assertEqual([f for f in res_safe["findings"] if f["rule_id"] == "SOL-001"], [])

        # Adversarial negative 1: comment-only documentation MUST NOT suppress SOL-001
        comment_only_doc = r'''
#[derive(Accounts)]
pub struct CommentOnlyBypass<'info> {
    pub payer: Signer<'info>,
    /// CHECK: documented authority verified manually off-chain (must NOT suppress SOL-001)
    pub authority: UncheckedAccount<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
}
'''
        res_doc = audit_anchor_source(comment_only_doc, "sol001_doc_bypass.rs")
        self.assertTrue(any(f["rule_id"] == "SOL-001" for f in res_doc["findings"]))

        # Adversarial negative 2: mutable authority or missing canonical bump in sibling PDA MUST still fire SOL-001
        mut_and_nobump = r'''
#[derive(Accounts)]
pub struct MutLookup<'info> {
    pub admin: Signer<'info>,
    /// CHECK: mutable authority cannot be treated as read-only lookup key
    #[account(mut)]
    pub minter_authority: UncheckedAccount<'info>,
    #[account(mut, has_one = admin, seeds = [b"minter", minter_authority.key().as_ref()], bump)]
    pub minter: Account<'info, Minter>,
}
#[derive(Accounts)]
pub struct NoBumpLookup<'info> {
    pub admin: Signer<'info>,
    /// CHECK: sibling PDA lacks bump
    pub owner_key: UncheckedAccount<'info>,
    #[account(seeds = [b"owner", owner_key.key().as_ref()])]
    pub record: Account<'info, RecordState>,
}
'''
        res_bad = audit_anchor_source(mut_and_nobump, "sol001_mut_nobump.rs")
        sol001_titles = [f["title"] for f in res_bad["findings"] if f["rule_id"] == "SOL-001"]
        self.assertTrue(any("minter_authority" in t for t in sol001_titles))
        self.assertTrue(any("owner_key" in t for t in sol001_titles))

    def test_f05_sol002_sibling_binding_positive_and_adversarial_negatives(self):
        # Positive: address/equality/has_one + canonical RBAC PDA or direct equality to enforced Signer
        safe_src = r'''
#[derive(Accounts)]
pub struct SafeSiblingBinding<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub feed: Account<'info, FeedState>,
    #[account(constraint = ac_role.key() == feed.ac_role)]
    pub ac_role: Account<'info, AccessControlRoleState>,
    #[account(seeds = [b"role", ac_role.key().as_ref(), authority.key().as_ref()], bump)]
    pub authority_ac_role: Account<'info, AccountAccessControlRoleState>,
    #[account(mut)]
    pub direct_vault: Account<'info, VaultState>,
    #[account(constraint = direct_vault.authority == authority.key())]
    pub guard: Account<'info, GuardState>,
}
'''
        res_safe = audit_anchor_source(safe_src, "sol002_safe.rs")
        self.assertEqual([f for f in res_safe["findings"] if f["rule_id"] == "SOL-002"], [])

        # Adversarial negative: `!=`, `||` disjunction, and non-signer `==` MUST NOT suppress SOL-002
        bad_src = r'''
#[derive(Accounts)]
pub struct InequalityBypass<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub target: Account<'info, VaultState>,
    #[account(constraint = foo.key() != target.key())]
    pub foo: Account<'info, DecoyState>,
    #[account(seeds = [b"role", foo.key().as_ref(), authority.key().as_ref()], bump)]
    pub role_pda: Account<'info, RoleState>,
}
#[derive(Accounts)]
pub struct DisjunctionAndNonSignerBypass<'info> {
    pub authority: Signer<'info>,
    /// CHECK: not a signer
    pub fake_signer: UncheckedAccount<'info>,
    #[account(mut)]
    pub vault_or: Account<'info, VaultState>,
    #[account(constraint = vault_or.authority == authority.key() || vault_or.is_open)]
    pub helper_or: Account<'info, HelperState>,
    #[account(mut)]
    pub vault_nonsigner: Account<'info, VaultState>,
    #[account(constraint = vault_nonsigner.authority == fake_signer.key())]
    pub helper_ns: Account<'info, HelperState>,
}
'''
        res_bad = audit_anchor_source(bad_src, "sol002_bad.rs")
        sol002_titles = [f["title"] for f in res_bad["findings"] if f["rule_id"] == "SOL-002"]
        self.assertTrue(any("InequalityBypass.target" in t for t in sol002_titles), sol002_titles)
        self.assertTrue(any("vault_or" in t for t in sol002_titles), sol002_titles)
        self.assertTrue(any("vault_nonsigner" in t for t in sol002_titles), sol002_titles)

    def test_f05_sol004_typed_raw_invoke_positive_and_negative(self):
        safe_src = r'''
#[derive(Accounts)]
pub struct TypedInvoke<'info> {
    pub payer: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn run_typed(ctx: Context<TypedInvoke>, amount: u64, decimals: u8) -> Result<()> {
    let ix = spl_token_2022::instruction::mint_to_checked(
        ctx.accounts.token_program.to_account_info().key,
        ctx.accounts.payer.key,
        ctx.accounts.payer.key,
        ctx.accounts.payer.key,
        &[],
        amount,
        decimals,
    )?;
    anchor_lang::solana_program::program::invoke(&ix, &[])?;
    Ok(())
}
'''
        self.assertEqual([f for f in audit_anchor_source(safe_src)["findings"] if f["rule_id"] == "SOL-004"], [])

        # Negative: mutating ix.program_id after SPL builder OR passing untyped program account MUST fire SOL-004
        bad_src = r'''
#[derive(Accounts)]
pub struct MutatedInvoke<'info> {
    pub payer: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    /// CHECK: attacker-supplied program
    pub evil_prog: AccountInfo<'info>,
}
pub fn run_mutated(ctx: Context<MutatedInvoke>, amount: u64, decimals: u8) -> Result<()> {
    let mut ix = spl_token_2022::instruction::mint_to_checked(
        ctx.accounts.token_program.to_account_info().key,
        ctx.accounts.payer.key,
        ctx.accounts.payer.key,
        ctx.accounts.payer.key,
        &[],
        amount,
        decimals,
    )?;
    ix.program_id = ctx.accounts.evil_prog.key();
    anchor_lang::solana_program::program::invoke(&ix, &[])?;
    Ok(())
}
'''
        self.assertTrue(any(f["rule_id"] == "SOL-004" for f in audit_anchor_source(bad_src)["findings"]))

    def test_pinned_spl_cpi_clears_only_the_secure_arbitrary_cpi_case(self):
        root = pathlib.Path(__file__).resolve().parent / "benchmark" / "cases" / "sealevel_attacks"

        def rules(name: str):
            src = (root / name / "src" / "lib.rs").read_text(encoding="utf-8")
            return [f["rule_id"] for f in audit_anchor_source(src, f"{name}.rs")["findings"]]

        self.assertEqual(rules("5-arbitrary-cpi__secure"), [])
        insecure = rules("5-arbitrary-cpi__insecure")
        self.assertIn("SOL-004", insecure)
        self.assertIn("SOL-007", insecure)
        self.assertIn("SOL-001", insecure)
        self.assertEqual(rules("2-owner-checks__secure"), [])
        self.assertEqual(rules("2-owner-checks__insecure"), ["SOL-007"])
        self.assertEqual(rules("1-account-data-matching__insecure"), ["SOL-007"])
        # Same data-owner compare as owner-checks insecure. Clearing it would hide that miss.
        self.assertEqual(rules("1-account-data-matching__secure"), ["SOL-007"])

        late_pin = r'''
use anchor_lang::prelude::*;
use anchor_lang::solana_program;
#[derive(Accounts)]
pub struct Cpi<'info> {
    source: AccountInfo<'info>,
    destination: AccountInfo<'info>,
    authority: AccountInfo<'info>,
    token_program: AccountInfo<'info>,
}
pub fn cpi_late(ctx: Context<Cpi>, amount: u64) -> ProgramResult {
    solana_program::program::invoke(
        &spl_token::instruction::transfer(
            ctx.accounts.token_program.key,
            ctx.accounts.source.key,
            ctx.accounts.destination.key,
            ctx.accounts.authority.key,
            &[],
            amount,
        )?,
        &[ctx.accounts.source.clone(), ctx.accounts.destination.clone(), ctx.accounts.authority.clone()],
    )?;
    if &spl_token::ID != ctx.accounts.token_program.key {
        return Err(ProgramError::IncorrectProgramId);
    }
    Ok(())
}
'''
        late_rules = {f["rule_id"] for f in audit_anchor_source(late_pin, "late.rs")["findings"]}
        self.assertIn("SOL-004", late_rules)
        self.assertIn("SOL-007", late_rules)
        self.assertIn("SOL-001", late_rules)

        trusted_read = r'''
use anchor_lang::prelude::*;
use anchor_lang::solana_program;
use anchor_lang::solana_program::program_pack::Pack;
use spl_token::state::Account as SplTokenAccount;
#[derive(Accounts)]
pub struct Cpi<'info> {
    source: AccountInfo<'info>,
    destination: AccountInfo<'info>,
    authority: Signer<'info>,
    token_program: AccountInfo<'info>,
}
pub fn cpi_read(ctx: Context<Cpi>, amount: u64) -> ProgramResult {
    if &spl_token::ID != ctx.accounts.token_program.key {
        return Err(ProgramError::IncorrectProgramId);
    }
    let token = SplTokenAccount::unpack(&ctx.accounts.source.data.borrow())?;
    msg!("{}", token.amount);
    solana_program::program::invoke(
        &spl_token::instruction::transfer(
            ctx.accounts.token_program.key,
            ctx.accounts.source.key,
            ctx.accounts.destination.key,
            ctx.accounts.authority.key,
            &[],
            amount,
        )?,
        &[ctx.accounts.source.clone(), ctx.accounts.destination.clone(), ctx.accounts.authority.clone()],
    )?;
    Ok(())
}
'''
        read_hits = [f["title"] for f in audit_anchor_source(trusted_read, "read.rs")["findings"] if f["rule_id"] == "SOL-007"]
        self.assertTrue(any("source" in t for t in read_hits), read_hits)
        self.assertFalse(any("destination" in t for t in read_hits), read_hits)

    def test_f05_sol006_modern_closure_positive_and_negative(self):
        safe_src = r'''
pub fn close_modern(acc: &mut AccountInfo<'_>, dst: &mut AccountInfo<'_>, system_program: &Program<System>) -> Result<()> {
    **dst.lamports.borrow_mut() = dst.lamports().checked_add(acc.lamports()).unwrap();
    **acc.lamports.borrow_mut() = 0;
    acc.assign(&system_program.key());
    acc.realloc(0, false)?;
    Ok(())
}
'''
        self.assertEqual([f for f in audit_anchor_source(safe_src)["findings"] if f["rule_id"] == "SOL-006"], [])

        # Negative: missing either assign(&system_program...) OR realloc(0, ...) MUST still fire SOL-006
        only_realloc = r'''
pub fn close_only_realloc(acc: &mut AccountInfo<'_>, dst: &mut AccountInfo<'_>) -> Result<()> {
    **dst.lamports.borrow_mut() = dst.lamports().checked_add(acc.lamports()).unwrap();
    **acc.lamports.borrow_mut() = 0;
    acc.realloc(0, false)?;
    Ok(())
}
'''
        only_assign = r'''
pub fn close_only_assign(acc: &mut AccountInfo<'_>, dst: &mut AccountInfo<'_>, system_program: &Program<System>) -> Result<()> {
    **dst.lamports.borrow_mut() = dst.lamports().checked_add(acc.lamports()).unwrap();
    **acc.lamports.borrow_mut() = 0;
    acc.assign(&system_program.key());
    Ok(())
}
'''
        self.assertTrue(any(f["rule_id"] == "SOL-006" for f in audit_anchor_source(only_realloc)["findings"]))
        self.assertTrue(any(f["rule_id"] == "SOL-006" for f in audit_anchor_source(only_assign)["findings"]))

    def test_f05_sol007_multiline_check_positive_and_negative(self):
        safe_src = r'''
#[derive(Accounts)]
pub struct MultiLineCheckOk<'info> {
    /// CHECK:
    /// validated via address constraint below
    #[account(
        mut,
        address = req.user
    )]
    pub user_account: AccountInfo<'info>,
}
'''
        self.assertEqual([f for f in audit_anchor_source(safe_src)["findings"] if f["rule_id"] == "SOL-007"], [])

        # Negative: plain `// CHECK:` or doc comment without CHECK above multi-line attr MUST still fire SOL-007
        bad_src = r'''
#[derive(Accounts)]
pub struct MultiLineCheckMissing<'info> {
    // CHECK: double-slash is not a Rust doc comment
    #[account(
        mut,
        address = req.user
    )]
    pub first_raw: AccountInfo<'info>,
    /// Regular doc comment without check marker
    #[account(
        mut,
        address = req.user
    )]
    pub second_raw: UncheckedAccount<'info>,
}
'''
        sol007 = [f for f in audit_anchor_source(bad_src)["findings"] if f["rule_id"] == "SOL-007"]
        self.assertEqual(len(sol007), 2, sol007)

    def test_f05_sol008_helper_token_interface_positive_and_negative(self):
        safe_src = r'''
pub fn transfer_ok<'info>(
    token_program: &Interface<'info, TokenInterface>,
    from: &AccountInfo<'info>,
    to: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    mint: &AccountInfo<'info>,
    amount: u64,
) -> Result<()> {
    anchor_spl::token_2022::transfer_checked(
        CpiContext::new(token_program.to_account_info(), TransferChecked { from: from.clone(), to: to.clone(), authority: authority.clone(), mint: mint.clone() }),
        amount,
        6,
    )?;
    Ok(())
}
'''
        self.assertEqual([f for f in audit_anchor_source(safe_src)["findings"] if f["rule_id"] == "SOL-008"], [])

        bad_src = safe_src.replace("&Interface<'info, TokenInterface>", "&AccountInfo<'info>")
        self.assertTrue(any(f["rule_id"] == "SOL-008" for f in audit_anchor_source(bad_src)["findings"]))

    def test_sol008_error_enum_variant_is_not_extension_authority(self):
        src = r'''
use anchor_lang::prelude::*;

#[error_code]
pub enum WhirlpoolError {
    NoExtraAccountsForTransferHook, // 0x17a2 (6050)
    InvalidPermanentDelegate,
}

pub fn set_ok(ctx: Context<OkIx>) -> Result<()> {
    require!(ctx.accounts.authority.is_signer, WhirlpoolError::NoExtraAccountsForTransferHook);
    Ok(())
}

#[derive(Accounts)]
pub struct OkIx<'info> {
    pub authority: Signer<'info>,
}
'''
        hits = [f for f in audit_anchor_source(src)["findings"] if f["rule_id"] == "SOL-008"]
        self.assertEqual(hits, [], hits)

        bad = r'''
use anchor_lang::prelude::*;
pub fn accept_mint(ctx: Context<AcceptMint>) -> Result<()> {
    let _ext = spl_token_2022::extension::permanent_delegate::get_permanent_delegate(&ctx.accounts.mint);
    Ok(())
}
#[derive(Accounts)]
pub struct AcceptMint<'info> {
    pub authority: Signer<'info>,
    /// CHECK: mint read only
    pub mint: AccountInfo<'info>,
}
'''
        self.assertTrue(any(f["rule_id"] == "SOL-008" for f in audit_anchor_source(bad)["findings"]))

    def test_f05_sol009_snake_bump_and_helper_positive_and_negative(self):
        safe_src = r'''
pub fn helper_signed_ok<'info>(
    vault_common: &Pubkey,
    vault_seed: &[u8],
    token_program: &Interface<'info, TokenInterface>,
) -> Result<()> {
    let (_, vault_pda_bump_seed) = Pubkey::find_program_address(&[vault_seed, vault_common.as_ref()], &crate::ID);
    let _cpi = CpiContext::new_with_signer(
        token_program.to_account_info(),
        Transfer { from: token_program.to_account_info() },
        &[&[vault_seed, vault_common.as_ref(), &[vault_pda_bump_seed]]],
    );
    Ok(())
}
'''
        self.assertEqual([f for f in audit_anchor_source(safe_src)["findings"] if f["rule_id"] == "SOL-009"], [])

        # Negative 1: helper taking &[u8] seed WITHOUT find_program_address
        no_find_pda = r'''
pub fn helper_unvalidated_seed<'info>(
    vault_seed: &[u8],
    token_program: &Interface<'info, TokenInterface>,
) -> Result<()> {
    let _cpi = CpiContext::new_with_signer(
        token_program.to_account_info(),
        Transfer { from: token_program.to_account_info() },
        &[&[vault_seed, &[255u8]]],
    );
    Ok(())
}
'''
        # Negative 2: helper passing untyped &AccountInfo<'info> as CPI target program
        untyped_prog_helper = safe_src.replace("&Interface<'info, TokenInterface>", "&AccountInfo<'info>")
        # Negative 3: Context handler with missing bump variable in PDA seeds
        no_bump_ctx = r'''
#[derive(Accounts)]
pub struct MissingBumpCpi<'info> {
    pub authority: Signer<'info>,
    pub vault: Account<'info, VaultState>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn missing_bump(ctx: Context<MissingBumpCpi>) -> Result<()> {
    let _cpi = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer { from: ctx.accounts.vault.to_account_info() },
        &[&[b"vault", ctx.accounts.vault.key().as_ref()]],
    );
    Ok(())
}
'''
        self.assertTrue(any(f["rule_id"] == "SOL-009" for f in audit_anchor_source(no_find_pda)["findings"]))
        self.assertTrue(any(f["rule_id"] == "SOL-009" for f in audit_anchor_source(untyped_prog_helper)["findings"]))
        self.assertTrue(any(f["rule_id"] == "SOL-009" for f in audit_anchor_source(no_bump_ctx)["findings"]))

    def test_f05_mutation_recall_on_real_world_anchor_patterns(self):
        """Mutation test outside SAMPLE_VULNERABLE_VAULT proving real bugs injected into production idioms are caught."""
        base_ok = r'''
#[derive(Accounts)]
pub struct ProdVaultOp<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut)]
    pub vault_common: Account<'info, VaultCommonState>,
    #[account(seeds = [b"role", vault_common.ac_role.as_ref(), authority.key().as_ref()], bump)]
    pub authority_role: Account<'info, RoleState>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn prod_op(ctx: Context<ProdVaultOp>, amount: u64) -> Result<()> {
    let (_, vault_pda_bump_seed) = Pubkey::find_program_address(&[b"v", ctx.accounts.vault_common.key().as_ref()], &crate::ID);
    let _cpi = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer { from: ctx.accounts.vault_common.to_account_info() },
        &[&[b"v", ctx.accounts.vault_common.key().as_ref(), &[vault_pda_bump_seed]]],
    );
    let _ = amount;
    Ok(())
}
'''
        self.assertEqual(audit_anchor_source(base_ok)["total_findings"], 0)

        # Mutation 1: downgrade Signer -> UncheckedAccount (with /// CHECK:) => SOL-001 + SOL-002
        m1 = base_ok.replace("pub authority: Signer<'info>,", "/// CHECK: mutated\n    pub authority: UncheckedAccount<'info>,")
        m1_rules = {f["rule_id"] for f in audit_anchor_source(m1)["findings"]}
        self.assertTrue({"SOL-001", "SOL-002"}.issubset(m1_rules), m1_rules)

        # Mutation 2: drop vault_common from sibling RBAC PDA seeds => SOL-002
        m2 = base_ok.replace("vault_common.ac_role.as_ref(), ", "")
        self.assertIn("SOL-002", {f["rule_id"] for f in audit_anchor_source(m2)["findings"]})

        # Mutation 3: downgrade token_program to UncheckedAccount => SOL-004 + SOL-007 + SOL-009
        m3 = base_ok.replace("pub token_program: Interface<'info, TokenInterface>,", "pub token_program: UncheckedAccount<'info>,")
        m3_rules = {f["rule_id"] for f in audit_anchor_source(m3)["findings"]}
        self.assertTrue({"SOL-004", "SOL-007", "SOL-009"}.issubset(m3_rules), m3_rules)

        # Mutation 4: accept caller-supplied bump in Context handler => SOL-009
        m4 = base_ok.replace("amount: u64)", "amount: u64, user_bump: u8)").replace("&[vault_pda_bump_seed]", "&[user_bump]")
        self.assertIn("SOL-009", {f["rule_id"] for f in audit_anchor_source(m4)["findings"]})

    def test_v11_historical_recall_and_precision_gaps(self):
        """v1.0 holes: SOL-003 recall 0, SOL-002 precision 50, SOL-006 recall 66.7, SOL-010 recall 50."""
        root = os.path.join(os.path.dirname(__file__), "benchmark", "cases")

        def rules(rel: str):
            res = audit_anchor_project(os.path.join(root, rel))
            return {f["rule_id"] for f in res["findings"]}

        self.assertIn("SOL-003", rules("solguard_extended/sol003_unchecked_arithmetic__insecure"))
        self.assertNotIn("SOL-003", rules("solguard_extended/sol003_unchecked_arithmetic__secure"))
        recommended = rules("sealevel_attacks/9-closing-accounts__recommended")
        self.assertEqual(recommended, set(), recommended)
        self.assertIn("SOL-006", rules("sealevel_attacks/9-closing-accounts__insecure-still-still"))
        self.assertNotIn("SOL-006", rules("sealevel_attacks/9-closing-accounts__secure"))
        self.assertIn("SOL-006", rules("sealevel_attacks/9-closing-accounts__insecure"))
        self.assertIn("SOL-010", rules("sealevel_attacks/8-pda-sharing__insecure"))
        self.assertEqual(rules("sealevel_attacks/8-pda-sharing__secure"), set())
        self.assertEqual(rules("sealevel_attacks/8-pda-sharing__recommended"), set())
        self.assertIn("SOL-010", rules("solguard_extended/sol010_pda_missing_bump__insecure"))
        self.assertEqual(rules("solguard_extended/sol010_pda_missing_bump__secure"), set())

        self.assertIn("SOL-011", rules("sealevel_attacks/6-duplicate-mutable-accounts__insecure"))
        self.assertNotIn("SOL-011", rules("sealevel_attacks/6-duplicate-mutable-accounts__secure"))
        self.assertNotIn("SOL-011", rules("sealevel_attacks/6-duplicate-mutable-accounts__recommended"))
        self.assertIn("SOL-012", rules("sealevel_attacks/4-initialization__insecure"))
        self.assertNotIn("SOL-012", rules("sealevel_attacks/4-initialization__secure"))
        self.assertNotIn("SOL-012", rules("sealevel_attacks/4-initialization__recommended"))
        self.assertIn("SOL-013", rules("sealevel_attacks/10-sysvar-address-checking__insecure"))
        self.assertNotIn("SOL-013", rules("sealevel_attacks/10-sysvar-address-checking__secure"))
        self.assertNotIn("SOL-013", rules("sealevel_attacks/10-sysvar-address-checking__recommended"))

        # Manual body proofs clear the secure twin and must not clear the insecure twin.
        self.assertEqual(rules("sealevel_attacks/0-signer-authorization__secure"), set())
        self.assertIn("SOL-001", rules("sealevel_attacks/0-signer-authorization__insecure"))
        self.assertEqual(rules("sealevel_attacks/2-owner-checks__secure"), set())
        self.assertIn("SOL-007", rules("sealevel_attacks/2-owner-checks__insecure"))
        self.assertEqual(rules("sealevel_attacks/3-type-cosplay__secure"), set())
        self.assertIn("SOL-007", rules("sealevel_attacks/3-type-cosplay__insecure"))
        self.assertEqual(rules("sealevel_attacks/4-initialization__secure"), set())
        self.assertEqual(rules("sealevel_attacks/10-sysvar-address-checking__secure"), set())
        self.assertEqual(rules("sealevel_attacks/9-closing-accounts__secure"), set())
        self.assertTrue(rules("sealevel_attacks/1-account-data-matching__secure"))
        self.assertIn("SOL-007", rules("sealevel_attacks/1-account-data-matching__insecure"))
        self.assertIn("SOL-004", rules("sealevel_attacks/5-arbitrary-cpi__insecure"))
        self.assertEqual(rules("sealevel_attacks/5-arbitrary-cpi__secure"), set())

    def test_inline_attributes_and_compact_accounts_structs(self):
        """Ensure inline `#[account(...)] pub field: Type,` and single-line structs are parsed identically to Rust syn."""
        inline_sol011 = r'''
use anchor_lang::prelude::*;
#[program] pub mod m { pub fn upd(ctx: Context<Upd>, a: u64) -> Result<()> { ctx.accounts.user_a.data = a; ctx.accounts.user_b.data = a; Ok(()) } }
#[derive(Accounts)] pub struct Upd<'info> { #[account(mut)] pub user_a: Account<'info, User>, #[account(mut)] pub user_b: Account<'info, User>, }
#[account] pub struct User { pub data: u64 }
'''
        r11 = {f["rule_id"] for f in audit_anchor_source(inline_sol011)["findings"]}
        self.assertTrue({"SOL-002", "SOL-011"}.issubset(r11), r11)

        inline_sol012 = r'''
use anchor_lang::prelude::*;
#[program] pub mod m { pub fn init(ctx: Context<Init>) -> Result<()> { let mut u = User::try_from_slice(&ctx.accounts.user.data.borrow())?; u.authority = ctx.accounts.authority.key(); u.serialize(&mut *ctx.accounts.user.data.borrow_mut())?; Ok(()) } }
#[derive(Accounts)] pub struct Init<'info> { #[account(mut)] pub user: AccountInfo<'info>, pub authority: Signer<'info>, }
'''
        r12 = {f["rule_id"] for f in audit_anchor_source(inline_sol012)["findings"]}
        self.assertTrue({"SOL-007", "SOL-012"}.issubset(r12), r12)

        inline_safe = r'''
use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct SafeInline<'info> {
    #[account(mut, has_one = authority, constraint = user_a.key() != user_b.key())] pub user_a: Account<'info, User>,
    #[account(mut, has_one = authority)] pub user_b: Account<'info, User>,
    pub authority: Signer<'info>,
}
'''
        self.assertEqual(audit_anchor_source(inline_safe)["findings"], [])

    def test_sol003_respects_release_overflow_checks(self):
        """Release overflow-checks drop SOL-003. Dev-only and explicit false do not.
        A workspace profile wins over a member manifest. In-memory snippets stay flagged.
        """
        src = (
            "use anchor_lang::prelude::*;\n"
            "#[program]\n"
            "pub mod arith {\n"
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
            "pub struct VaultState { pub authority: Pubkey, pub balance: u64 }\n"
        )
        bare = audit_anchor_source(src)
        self.assertIn("SOL-003", {f["rule_id"] for f in bare["findings"]})
        self.assertNotIn("release_overflow_checks", bare)

        def write_tree(root, cargo_text, member_cargo=None):
            root = pathlib.Path(root)
            (root / "programs" / "vault" / "src").mkdir(parents=True)
            (root / "Cargo.toml").write_text(cargo_text, encoding="utf-8")
            (root / ".git").mkdir()
            if member_cargo is not None:
                (root / "programs" / "vault" / "Cargo.toml").write_text(member_cargo, encoding="utf-8")
            (root / "programs" / "vault" / "src" / "lib.rs").write_text(src, encoding="utf-8")
            return root

        with tempfile.TemporaryDirectory() as tmp:
            enabled = write_tree(
                pathlib.Path(tmp) / "on",
                "[workspace]\nmembers = [\"programs/*\"]\n\n[profile.release]\noverflow-checks = true\n",
                "[package]\nname = \"vault\"\nversion = \"0.1.0\"\n\n[profile.release]\noverflow-checks = false\n",
            )
            hit = audit_anchor_project(str(enabled / "programs"))
            self.assertNotIn("SOL-003", {f["rule_id"] for f in hit["findings"]}, hit["findings"])
            self.assertTrue(hit.get("release_overflow_checks"))
            self.assertGreaterEqual(hit.get("sol003_suppressed", 0), 1)
            # Other rules on this snippet must stay empty: only the wrap was suppressed.
            self.assertEqual(hit["findings"], [])

            disabled = write_tree(
                pathlib.Path(tmp) / "off",
                "[workspace]\nmembers = [\"programs/*\"]\n\n[profile.release]\noverflow-checks = false\n",
                "[package]\nname = \"vault\"\nversion = \"0.1.0\"\n\n[profile.release]\noverflow-checks = true\n",
            )
            still = audit_anchor_project(str(disabled / "programs"))
            self.assertIn("SOL-003", {f["rule_id"] for f in still["findings"]})
            self.assertNotIn("release_overflow_checks", still)

            dev_only = write_tree(
                pathlib.Path(tmp) / "dev",
                "[package]\nname = \"vault\"\nversion = \"0.1.0\"\n\n[profile.dev]\noverflow-checks = true\n",
            )
            dev_hit = audit_anchor_project(str(dev_only / "programs"))
            self.assertIn("SOL-003", {f["rule_id"] for f in dev_hit["findings"]})


if __name__ == "__main__":
    unittest.main()
