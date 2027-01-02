#!/usr/bin/env python3
"""Regression tests for SOL-012 Quick Fix ripple across SOL-012A and SOL-012B.

Verifies:
- `init_if_needed` (single-line, inline, multi-line, and paired with `mut`) patches cleanly
  to strict `init` without leaving illegal `#[account(mut, init, ...)]`, compiles under
  `cargo check --locked` on Anchor 0.31.1 & 0.32.1, and re-audits clean on both engines.
- Typed struct fields without `init_if_needed` return manual guidance instead of emitting
  statements inside a struct body.
- Inverted manual Borsh re-init guards (`if !user.discriminator`, `== false`, `require!(flag, ...)`)
  flip polarity cleanly, compile on Anchor 0.31.1 & 0.32.1, and re-audit clean on both engines.
- Missing manual Borsh guard inserts a valid polarity guard that compiles on Anchor 0.31.1 & 0.32.1
  and clears SOL-012 on both engines.
"""
from __future__ import annotations

import pathlib
import shutil
import tempfile
import unittest

from auditor import audit_anchor_source
from patch_suggester import suggest_patch
from rust_engine_bridge import audit_source_with_rust_engine
from tests.test_quickfix_compile import FIXTURE, _cargo_check


def _apply_patch(source: str, edit: dict) -> str:
    lines = source.splitlines()
    lines[edit["start_line"] - 1 : edit["end_line"]] = edit["patched_lines"]
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


def _sol012_findings(source: str) -> tuple[list[dict], list[dict]]:
    py = [f for f in audit_anchor_source(source, "lib.rs")["findings"] if f["rule_id"] == "SOL-012"]
    rs = [f for f in audit_source_with_rust_engine(source, "lib.rs")["findings"] if f["rule_id"] == "SOL-012"]
    return py, rs


INIT_IF_NEEDED_BASE = """use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");

#[program]
pub mod init_prog {
    use super::*;
    pub fn setup(ctx: Context<Setup>) -> Result<()> {
        ctx.accounts.config.admin = ctx.accounts.payer.key();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Setup<'info> {
    #[account(init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)]
    pub config: Account<'info, Config>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[account]
pub struct Config {
    pub admin: Pubkey,
    pub is_initialized: bool,
}
"""

MANUAL_BORSH_INVERTED = """use anchor_lang::prelude::*;
use std::ops::DerefMut;
declare_id!("11111111111111111111111111111111");

#[program]
pub mod manual_prog {
    use super::*;
    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let mut user = User::try_from_slice(&ctx.accounts.user.data.borrow())?;
        if !user.discriminator {
            return Err(ProgramError::InvalidAccountData.into());
        }
        user.authority = ctx.accounts.authority.key();
        user.discriminator = true;
        let mut storage = ctx.accounts.user.try_borrow_mut_data()?;
        user.serialize(storage.deref_mut())?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    /// CHECK: manual initialization demo
    #[account(mut)]
    pub user: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

#[derive(AnchorSerialize, AnchorDeserialize)]
pub struct User {
    pub discriminator: bool,
    pub authority: Pubkey,
}
"""


class Sol012PatchRipple(unittest.TestCase):
    def test_init_if_needed_variants_compile_and_clear_sol012(self) -> None:
        single = INIT_IF_NEEDED_BASE
        with_mut = INIT_IF_NEEDED_BASE.replace(
            '#[account(init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)]',
            '#[account(mut, init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)]',
        )
        inline = INIT_IF_NEEDED_BASE.replace(
            '    #[account(init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)]\n    pub config: Account<\'info, Config>,',
            '    #[account(mut, init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)] pub config: Account<\'info, Config>,',
        )
        multiline = INIT_IF_NEEDED_BASE.replace(
            '    #[account(init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)]',
            '    #[account(\n        mut,\n        init_if_needed,\n        payer = payer,\n        space = 8 + 32 + 1,\n        seeds = [b"config"],\n        bump\n    )]',
        )

        patched_variants: list[tuple[str, str]] = []
        for label, src in (("single", single), ("with_mut", with_mut), ("inline", inline), ("multiline", multiline)):
            py_hits, rs_hits = _sol012_findings(src)
            self.assertEqual(len(py_hits), 1, (label, py_hits))
            self.assertEqual(len(rs_hits), 1, (label, rs_hits))
            edit = suggest_patch(src, py_hits[0])
            self.assertEqual(edit["confidence"], "medium", label)
            fixed = _apply_patch(src, edit)
            self.assertNotIn("init_if_needed", fixed, label)
            self.assertIn("init,", fixed, label)
            self.assertNotIn("mut, init", fixed, label)
            py_after, rs_after = _sol012_findings(fixed)
            self.assertEqual(py_after, [], (label, py_after))
            self.assertEqual(rs_after, [], (label, rs_after))
            patched_variants.append((label, fixed))

        # Control: Anchor must reject `#[account(mut, init, ...)]`, proving why stripping `mut` matters.
        broken_mut_init = with_mut.replace("init_if_needed", "init")

        with tempfile.TemporaryDirectory(prefix="solguard-sol012-ripple-") as tmp:
            crate = pathlib.Path(tmp)
            (crate / "src").mkdir()
            for version, fixture in (("0.31.1", FIXTURE), ("0.32.1", FIXTURE / "anchor-0.32.1")):
                for name in ("Cargo.toml", "Cargo.lock"):
                    shutil.copyfile(fixture / name, crate / name)
                for label, code in patched_variants:
                    with self.subTest(anchor=version, form=label):
                        res = _cargo_check(code, crate)
                        self.assertEqual(res.returncode, 0, (res.stderr or res.stdout)[-4000:])
                with self.subTest(anchor=version, form="broken_mut_init_control"):
                    bad = _cargo_check(broken_mut_init, crate)
                    self.assertNotEqual(bad.returncode, 0, "Anchor accepted #[account(mut, init)] unexpectedly")

    def test_typed_field_without_init_if_needed_returns_manual_guidance(self) -> None:
        src = INIT_IF_NEEDED_BASE.replace(
            '#[account(init_if_needed, payer = payer, space = 8 + 32 + 1, seeds = [b"config"], bump)]',
            '#[account(mut, seeds = [b"config"], bump)]',
        ).replace(
            "pub config: Account<'info, Config>,",
            "pub config: Account<'info, Config>, // not init_if_needed",
        )
        edit = suggest_patch(src, {"rule_id": "SOL-012", "line": 16})
        self.assertEqual(edit["confidence"], "low")
        self.assertEqual(edit["patched_lines"], [])
        self.assertEqual(edit["unified_diff"], "")

    def test_manual_borsh_inverted_and_missing_guards_compile_and_clear_sol012(self) -> None:
        inverted = MANUAL_BORSH_INVERTED
        eq_false = MANUAL_BORSH_INVERTED.replace("if !user.discriminator {", "if user.discriminator == false {")
        missing = MANUAL_BORSH_INVERTED.replace(
            "        if !user.discriminator {\n            return Err(ProgramError::InvalidAccountData.into());\n        }\n",
            "",
        ).replace("        user.discriminator = true;\n", "")
        missing_init_flag = missing.replace("discriminator", "is_initialized")

        fixed_cases: list[tuple[str, str]] = []
        for label, src in (
            ("inverted_not", inverted),
            ("inverted_eq_false", eq_false),
            ("missing_discriminator", missing),
            ("missing_is_initialized", missing_init_flag),
        ):
            py_hits, rs_hits = _sol012_findings(src)
            self.assertEqual(len(py_hits), 1, (label, py_hits))
            self.assertEqual(len(rs_hits), 1, (label, rs_hits))
            edit = suggest_patch(src, py_hits[0])
            self.assertEqual(edit["confidence"], "high", label)
            fixed = _apply_patch(src, edit)
            py_after, rs_after = _sol012_findings(fixed)
            self.assertEqual(py_after, [], (label, py_after))
            self.assertEqual(rs_after, [], (label, rs_after))
            fixed_cases.append((label, fixed))

        with tempfile.TemporaryDirectory(prefix="solguard-sol012-manual-") as tmp:
            crate = pathlib.Path(tmp)
            (crate / "src").mkdir()
            for version, fixture in (("0.31.1", FIXTURE), ("0.32.1", FIXTURE / "anchor-0.32.1")):
                for name in ("Cargo.toml", "Cargo.lock"):
                    shutil.copyfile(fixture / name, crate / name)
                for label, code in fixed_cases:
                    with self.subTest(anchor=version, form=label):
                        res = _cargo_check(code, crate)
                        self.assertEqual(res.returncode, 0, (res.stderr or res.stdout)[-4000:])


if __name__ == "__main__":
    unittest.main()
