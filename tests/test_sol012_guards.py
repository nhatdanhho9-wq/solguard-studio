"""Check both front ends against the same re-initialization controls."""
from pathlib import Path
import unittest

from auditor import audit_anchor_source
from rust_engine_bridge import audit_source_with_rust_engine

SUITE = Path(__file__).resolve().parents[1] / "benchmark/cases/sealevel_attacks"
CONFIG = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Setup<'info> {
    #[account(init_if_needed, payer = payer, space = 41, seeds = [b"config"], bump)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}
#[account]
pub struct Config { pub admin: Pubkey, pub is_initialized: bool }
pub fn setup(ctx: Context<Setup>) -> Result<()> {
    let state = &mut ctx.accounts.config;
    CHECK_STATE
    state.admin = ctx.accounts.payer.key();
    state.is_initialized = true;
    Ok(())
}
"""
GUARD = 'require!(!state.is_initialized, ProgramError::AccountAlreadyInitialized);'


class InitializationGuards(unittest.TestCase):
    def check(self, source, vulnerable):
        for engine in (audit_anchor_source, audit_source_with_rust_engine):
            with self.subTest(engine=engine.__name__):
                report = engine(source, "lib.rs")
                self.assertFalse(report.get("scope_warnings") or report.get("parse_warnings"))
                hits = [f for f in report["findings"] if f["rule_id"] == "SOL-012"]
                self.assertEqual(len(hits), int(vulnerable), report["findings"])
                if vulnerable:
                    self.assertEqual(hits[0]["severity"], "CRITICAL")
                    self.assertLess(report["security_score"], 100)
                else:
                    self.assertEqual(report["security_score"], 100, report["findings"])

    def test_manual_guard_polarity(self):
        source = (SUITE / "4-initialization__secure/src/lib.rs").read_text()
        self.assertIn("if user.discriminator {", source)
        self.check(source, False)
        for condition in ("!user.discriminator", "user.discriminator == false",
                          "user.discriminator && false", "other.discriminator"):
            with self.subTest(condition=condition):
                self.check(source.replace("if user.discriminator", "if " + condition), True)
        self.check(source.replace("return Err(ProgramError::InvalidAccountData);", 'msg!("already set");'), True)

    def test_discarded_call_with_check_comment(self):
        source = (SUITE / "4-initialization__insecure/src/lib.rs").read_text()
        source = source.replace("    user: AccountInfo", "    /// CHECK: manual validation\n    user: AccountInfo")
        self.check(source.replace("user.authority =", "let _ = is_initialized();\n        user.authority ="), True)

    def test_config_singleton(self):
        for guard in ("", "let _ = state.is_initialized;", "let _ = is_initialized();",
                      "require!(state.is_initialized, ProgramError::InvalidAccountData);",
                      'msg!("require!(!state.is_initialized, E)");',
                      "if false { " + GUARD + " }", GUARD.replace("state.", "other."),
                      GUARD.replace(", ProgramError", " || true, ProgramError")):
            with self.subTest(guard=guard):
                self.check(CONFIG.replace("CHECK_STATE", guard), True)
        for guard in (GUARD, GUARD.replace("state.", "ctx.accounts.config."),
                      "if state.is_initialized { return Err(ProgramError::AccountAlreadyInitialized.into()); }",
                      "require!(state.is_initialized == false, ProgramError::AccountAlreadyInitialized);"):
            with self.subTest(guard=guard):
                self.check(CONFIG.replace("CHECK_STATE", guard), False)
        self.check(CONFIG.replace("CHECK_STATE", "").replace("init_if_needed", "init"), False)

    def test_late_guard_or_guard_in_other_handler(self):
        self.check(CONFIG.replace("CHECK_STATE", "").replace("Ok(())", GUARD + "\n    Ok(())"), True)
        guarded = CONFIG.replace("CHECK_STATE", GUARD)
        self.check(guarded + "\npub fn reset(ctx: Context<Setup>) -> Result<()> {\n"
                   "    ctx.accounts.config.admin = ctx.accounts.payer.key();\n    Ok(())\n}\n", True)

    def test_shared_context_across_files(self):
        from auditor import audit_anchor_project
        from rust_engine_bridge import audit_with_rust_engine
        context, handler = CONFIG.replace("CHECK_STATE", GUARD).split("pub fn setup")
        files = {"context.rs": context, "lib.rs": "pub fn setup" + handler}
        for engine in (audit_anchor_project, audit_with_rust_engine):
            with self.subTest(engine=engine.__name__):
                self.assertEqual(engine(files)["security_score"], 100)
                mixed = {**files, "reset.rs": "pub fn reset" + handler.replace(GUARD, "")}
                report = engine(mixed)
                self.assertEqual([f["rule_id"] for f in report["findings"]], ["SOL-012"])

    def test_comparison_macros(self):
        for name, literal in (("require_eq", "false"), ("require_neq", "true")):
            guard = f"{name}!(state.is_initialized, {literal}, ProgramError::AccountAlreadyInitialized);"
            self.check(CONFIG.replace("CHECK_STATE", guard), False)
            self.check(CONFIG.replace("CHECK_STATE", guard.replace(literal, "true" if literal == "false" else "false")), True)

    def test_adversarial_prefix_bypasses_sol007_borsh_guard_and_engine_parity(self):
        # Side-effecting `let` (wildcard or named) or `if ... else` mutation before guard must not pass.
        for bypass in (
            "let _ = std::mem::replace(&mut state.admin, ctx.accounts.payer.key());\n    " + GUARD,
            "let old = std::mem::replace(&mut state.admin, ctx.accounts.payer.key());\n    " + GUARD,
            "if state.is_initialized { return Err(ProgramError::InvalidAccountData).or(Ok(())); }",
            "if state.admin == ctx.accounts.payer.key() { return Err(ProgramError::InvalidAccountData.into()); } else { state.admin = ctx.accounts.payer.key(); }\n    " + GUARD,
        ):
            with self.subTest(bypass=bypass):
                self.check(CONFIG.replace("CHECK_STATE", bypass), True)

        # Typed alias (`let state: &mut Account<Config> = &mut ctx.accounts.config;`) must stay clean on both engines.
        typed_alias = CONFIG.replace(
            "let state = &mut ctx.accounts.config;",
            "let state: &mut Account<Config> = &mut ctx.accounts.config;",
        ).replace("CHECK_STATE", GUARD)
        self.check(typed_alias, False)

        # Custom state struct whose name merely contains `Mint` must NOT be skipped as an SPL Mint.
        mint_config = CONFIG.replace("pub struct Config", "pub struct MintConfig").replace(
            "Account<'info, Config>", "Account<'info, MintConfig>"
        ).replace("CHECK_STATE", "")
        self.check(mint_config, True)

        # Manual Borsh: `let _ = user.serialize(...)` before guard, or `ctx.accounts.user.is_initialized`, must fail on both engines.
        secure = (SUITE / "4-initialization__secure/src/lib.rs").read_text()
        ser_before_guard = secure.replace(
            "if user.discriminator {",
            "let _ = user.serialize(ctx.accounts.user.try_borrow_mut_data()?.deref_mut());\n        if user.discriminator {",
        )
        self.check(ser_before_guard, True)
        raw_ctx_flag = secure.replace(
            "if user.discriminator {\n            return Err(ProgramError::InvalidAccountData);\n        }",
            "require!(!ctx.accounts.user.is_initialized, ProgramError::AccountAlreadyInitialized);",
        ).replace("    user: AccountInfo", "    /// CHECK: manual\n    user: AccountInfo")
        self.check(raw_ctx_flag, True)

        # SOL-007 borsh_guard must NOT be cleared by `let _ = is_initialized();` on type-cosplay or inverted init guards.
        cosplay_insecure = (SUITE / "3-type-cosplay__insecure/src/lib.rs").read_text().replace(
            "if ctx.accounts.user.owner",
            "let _ = is_initialized();\n        if ctx.accounts.user.owner",
        )
        inverted_no_check = secure.replace("if user.discriminator {", "if !user.discriminator {")
        for engine in (audit_anchor_source, audit_source_with_rust_engine):
            with self.subTest(engine=engine.__name__, case="cosplay_discard_sol007"):
                rep = engine(cosplay_insecure, "lib.rs")
                self.assertEqual([f["rule_id"] for f in rep["findings"]], ["SOL-007"])
                self.assertLess(rep["security_score"], 100)
            with self.subTest(engine=engine.__name__, case="inverted_keeps_sol007_and_sol012"):
                rep = engine(inverted_no_check, "lib.rs")
                self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), ["SOL-007", "SOL-012"])

        # Rust SOL-012B fix_preview must replace `mut, init_if_needed` cleanly with `init` (no duplicate #[account]).
        with_mut = CONFIG.replace(
            '#[account(init_if_needed, payer = payer, space = 41, seeds = [b"config"], bump)]',
            '#[account(mut, init_if_needed, payer = payer, space = 41, seeds = [b"config"], bump)]',
        ).replace("CHECK_STATE", "")
        rs_hit = [f for f in audit_source_with_rust_engine(with_mut, "lib.rs")["findings"] if f["rule_id"] == "SOL-012"][0]
        added = "\n".join(
            ln for ln in rs_hit["fix_preview"].splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        )
        self.assertIn('#[account(init, payer = payer, space = 41, seeds = [b"config"], bump)]', added)
        self.assertNotIn("mut, init", added)
        self.assertNotIn("State::INIT_SPACE", added)
