"""Regression matrix for ownership checks on the mutable account itself."""
import unittest

from auditor import audit_anchor_source
from patch_suggester import suggest_patch
from rust_engine_bridge import audit_source_with_rust_engine

SOURCE = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    /// CHECK: A comparison with a non-signer is insufficient.
    pub other: UncheckedAccount<'info>,
    #[account(mut, constraint = EXPR)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Vault { pub authority: Pubkey, pub enabled: bool, pub amount: u64 }
"""

ENGINES = (audit_anchor_source, audit_source_with_rust_engine)


class TestOwnershipBinding(unittest.TestCase):
    def check_expression(self, expression, expected, template=SOURCE, needle="Update.vault", clean_score=False):
        source = template.replace("EXPR", expression)
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__, expression=expression):
                report = engine(source, "vault.rs")
                self.assertFalse(report.get("parse_warnings"), report.get("parse_warnings"))
                self.assertFalse(report.get("scope_warnings"), report.get("scope_warnings"))
                hits = [f for f in report["findings"] if f["rule_id"] == "SOL-002"]
                self.assertEqual(len(hits), int(expected), hits)
                if expected:
                    self.assertIn(needle, hits[0]["title"])
                    self.assertEqual(hits[0]["severity"], "CRITICAL")
                    self.assertNotEqual(report["security_score"], 100)
                elif clean_score:
                    self.assertEqual(report["security_score"], 100, report["findings"])

    def test_non_binding_conditions(self):
        for expression in (
            "authority.key() != vault.key()",
            "vault.authority == authority.key() || true",
            "true",
            "!(vault.authority == authority.key())",
            "vault.authority == other.key()",
            "other.key() == authority.key()",
            "vault.enabled == authority.is_signer",
            "vault.authority.ne(&authority.key())",
            "true, close = authority",
            "vault.enabled /* vault.authority == authority.key() */",
            "vault.enabled && (vault.authority == authority.key() || vault.enabled)",
            "(vault.authority == authority.key()) == false",
        ):
            self.check_expression(expression, True)

    def test_required_signer_equalities(self):
        for expression in (
            "vault.authority == authority.key()",
            "vault.authority == authority . key ()",
            "authority.key() == vault.authority @ ErrorCode::ConstraintRaw",
            "vault.authority.eq(&authority.key())",
            "((vault.authority == authority.key()) && vault.enabled)",
            "vault.authority == authority.key() && (vault.enabled || true)",
            "vault.authority == authority.key(), constraint = vault.enabled",
            "true, has_one = authority",
        ):
            self.check_expression(expression, False)
        self.check_expression("vault.authority == authority.key()", False,
                              SOURCE.replace("pub authority: Signer", "#[account(signer)] pub authority: AccountInfo"))

    def test_comparison_before_mut_is_not_a_generic(self):
        self.check_expression("vault.amount < 3", True,
                              SOURCE.replace("mut, constraint = EXPR", "constraint = EXPR, mut"))

    def test_self_constraint_matrix(self):
        template = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut, CONSTRAINT)]
    pub vault: Account<'info, Vault>,
    pub acct: ACCT,
    pub payer: Signer<'info>,
}
#[account]
pub struct Vault { pub authority: Pubkey, pub is_initialized: bool }
#[account]
pub struct Profile { pub authority: Pubkey }
pub fn update(ctx: Context<Update>) -> Result<()> {
    require!(!ctx.accounts.vault.is_initialized, ProgramError::AccountAlreadyInitialized);
    Ok(())
}
"""
        cases = (
            ("has_one = acct", "Signer<'info>", False),
            ("has_one = acct", "Account<'info, Profile>", True),
            ("address = acct.key()", "Signer<'info>", False),
            ("address = acct.key()", "Account<'info, Profile>", True),
            ("seeds = [acct.key().as_ref()], bump", "Signer<'info>", False),
            ("seeds = [acct.key().as_ref()], bump", "Account<'info, Profile>", True),
            (
                "init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [acct.key().as_ref()], bump",
                "Signer<'info>",
                False,
            ),
            (
                "init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [acct.key().as_ref()], bump",
                "Account<'info, Profile>",
                True,
            ),
            ("init_if_needed, payer = acct, space = 8 + 32 + 1", "Signer<'info>", True),
            ('seeds = [b"config"], bump', "Signer<'info>", False),
            ("init, payer = acct, space = 8 + 32 + 1", "Account<'info, Profile>", False),
            (
                'seeds = [authority.key().as_ref(), mint.key().as_ref()], bump',
                "Signer<'info>",
                True,
            ),
        )
        mint_accounts = """
    pub authority: Signer<'info>,
    pub mint: Account<'info, Profile>,"""
        for constraint, acct, expected in cases:
            source = template.replace("CONSTRAINT", constraint).replace("ACCT", acct)
            if "mint.key()" in constraint:
                source = source.replace(
                    "    pub acct: " + acct + ",\n    pub payer: Signer<'info>,",
                    mint_accounts + "\n    pub payer: Signer<'info>,",
                )
            self.check_expression(constraint, expected, source, clean_score=True)

    def test_address_follows_hub_seeds(self):
        clean = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Credit<'info> {
    pub authority: Signer<'info>,
    #[account(seeds = [b"hub", authority.key().as_ref()], bump)]
    pub hub: Account<'info, Hub>,
    #[account(mut, address = hub.treasury)]
    pub treasury: Account<'info, Treasury>,
}
#[account]
pub struct Hub { pub treasury: Pubkey, pub bump: u8 }
#[account]
pub struct Treasury { pub collected_fees: u64 }
"""
        loose = clean.replace("authority.key().as_ref()", "other.key().as_ref()").replace(
            "pub authority: Signer<'info>,",
            "pub authority: Signer<'info>,\n    pub other: Account<'info, Hub>,",
        )
        self.check_expression("hub.treasury", False, clean, clean_score=True)
        self.check_expression("other.key()", True, loose, "Credit.treasury", clean_score=True)

    def test_seed_roots_follow_a_bound_account(self):
        source = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    #[account(constraint = user.authority == authority.key())]
    pub user: Account<'info, Profile>,
    #[account(mut, seeds = [b"vault", user.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Profile { pub authority: Pubkey }
#[account]
pub struct Vault { pub authority: Pubkey }
"""
        self.check_expression("user.key()", False, source, clean_score=True)

    def test_has_one_chain_self_seed_and_instruction_arg_still_alert(self):
        chain = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    #[account(has_one = authority)]
    pub manager: Account<'info, Profile>,
    #[account(mut, has_one = manager)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Profile { pub authority: Pubkey }
#[account]
pub struct Vault { pub manager: Pubkey, pub enabled: bool }
"""
        own_seed = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    #[account(mut, seeds = [vault.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Vault { pub authority: Pubkey }
"""
        arg_seed = """use anchor_lang::prelude::*;
#[derive(Accounts)]
#[instruction(key: u64)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    #[account(mut, seeds = [key.to_le_bytes().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Vault { pub authority: Pubkey }
pub fn update(ctx: Context<Update>, key: u64) -> Result<()> {
    let _ = ctx.accounts.vault.authority;
    let _ = key;
    Ok(())
}
"""
        self.check_expression("has_one = manager", True, chain, clean_score=True)
        self.check_expression("vault.key()", True, own_seed, clean_score=True)
        self.check_expression("key.to_le_bytes()", True, arg_seed, clean_score=True)

    def test_init_if_needed_without_mut_multi_has_one_meta_spoofs_and_or_branches(self):
        # Idiomatic Anchor `init_if_needed` implies mutability even without `mut`.
        init_no_mut_unbound = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 64)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Vault { pub authority: Pubkey, pub is_initialized: bool }
pub fn update(ctx: Context<Update>) -> Result<()> {
    require!(!ctx.accounts.vault.is_initialized, ProgramError::AccountAlreadyInitialized);
    Ok(())
}
"""
        init_no_mut_bound = init_no_mut_unbound.replace(
            "space = 8 + 64",
            'space = 8 + 64, seeds = [b"vault", authority.key().as_ref()], bump',
        )
        self.check_expression("init_if_needed_no_mut_unbound", True, init_no_mut_unbound, clean_score=True)
        self.check_expression("init_if_needed_no_mut_bound", False, init_no_mut_bound, clean_score=True)

        # Multiple `has_one` entries in one #[account(...)] must never overwrite the signer entry.
        multi_ho_ok = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    pub manager: Account<'info, Profile>,
    #[account(mut, has_one = authority, has_one = manager)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Profile { pub id: u64 }
#[account]
pub struct Vault { pub authority: Pubkey, pub manager: Pubkey }
"""
        multi_ho_bad = multi_ho_ok.replace("has_one = authority, has_one = manager", "has_one = manager, has_one = backup").replace(
            "pub manager: Account<'info, Profile>,",
            "pub manager: Account<'info, Profile>,\n    pub backup: Account<'info, Profile>,",
        )
        self.check_expression("multi_has_one_signer_first", False, multi_ho_ok, clean_score=True)
        self.check_expression("multi_has_one_both_nonsigner", True, multi_ho_bad, clean_score=True)

        # Non-key metadata on Signer (`.owner`, `.lamports()`, `.is_signer`) cannot satisfy SOL-002.
        addr_owner = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    #[account(mut, address = authority.owner)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Vault { pub authority: Pubkey }
"""
        seed_lamports = addr_owner.replace(
            "address = authority.owner",
            'seeds = [b"v", authority.lamports().to_le_bytes().as_ref()], bump',
        )
        seed_is_signer = addr_owner.replace(
            "address = authority.owner",
            'seeds = [b"v", &[authority.is_signer as u8]], bump',
        )
        self.check_expression("address = authority.owner", True, addr_owner, clean_score=True)
        self.check_expression("seeds = lamports", True, seed_lamports, clean_score=True)
        self.check_expression("seeds = is_signer", True, seed_is_signer, clean_score=True)

        # Constant identifier and numeric byte-slice seeds remain clean on both engines.
        const_ident = addr_owner.replace("address = authority.owner", "seeds = [CONFIG_SEED], bump")
        const_num = addr_owner.replace("address = authority.owner", 'seeds = [b"vault", &[1u8]], bump')
        self.check_expression("seeds = [CONFIG_SEED]", False, const_ident, clean_score=True)
        self.check_expression("seeds = [b\"vault\", &[1u8]]", False, const_num, clean_score=True)

        # Disjunction passes only when EVERY branch binds to a signer.
        self.check_expression(
            "vault.authority == authority.key() || vault.enabled == authority.key()",
            False,
        )
        self.check_expression(
            "vault.authority == authority.key() || vault.authority == other.key()",
            True,
        )

        # Rust fix_preview must match patch_suggester on init_if_needed and pre-existing has_one = authority.
        rs_init = [f for f in audit_source_with_rust_engine(init_no_mut_unbound, "init.rs")["findings"] if f["rule_id"] == "SOL-002"][0]
        self.assertEqual(rs_init["fix_preview"], "")
        self.assertEqual(rs_init["confidence"], "LOW")
        self.assertIn("init_if_needed", rs_init["fix"])

        raw_ho = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    /// CHECK: raw authority
    pub authority: UncheckedAccount<'info>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Vault { pub authority: Pubkey }
"""
        rs_ho = [f for f in audit_source_with_rust_engine(raw_ho, "raw_ho.rs")["findings"] if f["rule_id"] == "SOL-002"][0]
        self.assertNotIn("has_one = authority, has_one = authority", rs_ho["fix_preview"])
        self.assertIn("+    pub authority: Signer<'info>,", rs_ho["fix_preview"])

    def test_quick_fix_preserves_condition_and_rescans(self):
        for expression in ("vault.enabled", "vault.enabled,"):
            self.check_fix(SOURCE.replace("EXPR", expression))

    def check_fix(self, source):
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__):
                hit, = [f for f in engine(source)["findings"] if f["rule_id"] == "SOL-002"]
                edit = suggest_patch(source, hit)
                lines = source.splitlines()
                lines[edit["start_line"] - 1:edit["end_line"]] = edit["patched_lines"]
                fixed = "\n".join(lines)
                self.assertIn("constraint = vault.enabled, has_one = authority", fixed)
                self.assertEqual(fixed.count("#[account(mut"), 1)
                for check in ENGINES:
                    report = check(fixed)
                    self.assertFalse(report.get("parse_warnings"))
                    self.assertFalse([f for f in report["findings"] if f["rule_id"] == "SOL-002"])
