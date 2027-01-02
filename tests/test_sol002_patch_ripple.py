#!/usr/bin/env python3
"""Regression tests for SOL-002 Quick Fix ripple across self-constrained accounts.

Covers single-line, inline, and multi-line `has_one = <non-signer>`, already-present
`has_one = authority` with raw vs typed non-signer accounts, and `init_if_needed`.
"""
from __future__ import annotations

import pathlib
import shutil
import tempfile
import unittest

from patch_suggester import suggest_patch
from tests.test_quickfix_compile import FIXTURE, _cargo_check


def _apply_patch(source: str, edit: dict) -> str:
    lines = source.splitlines()
    lines[edit["start_line"] - 1 : edit["end_line"]] = edit["patched_lines"]
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


class Sol002PatchRipple(unittest.TestCase):
    def test_has_one_nonsigner_merges_into_existing_attr_without_duplicate_mut(self) -> None:
        single_line = """use anchor_lang::prelude::*;
declare_id!("11111111111111111111111111111111");

#[program]
pub mod vault_prog {
    use super::*;
    pub fn update(_ctx: Context<Update>) -> Result<()> { Ok(()) }
}

#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Signer<'info>,
    pub manager: Account<'info, Profile>,
    #[account(mut, has_one = manager)]
    pub vault: Account<'info, Vault>,
}

#[account]
pub struct Profile { pub id: u64 }

#[account]
pub struct Vault { pub authority: Pubkey, pub manager: Pubkey }
"""
        edit = suggest_patch(single_line, {"rule_id": "SOL-002", "line": 15})
        self.assertEqual(edit["confidence"], "high")
        fixed = _apply_patch(single_line, edit)
        self.assertEqual(fixed.count("#[account(mut"), 1)
        self.assertIn("#[account(mut, has_one = manager, has_one = authority)]", fixed)

        # Inline attribute form merges cleanly without duplicating #[account(mut, ...)]
        inline_src = single_line.replace(
            "    #[account(mut, has_one = manager)]\n    pub vault: Account<'info, Vault>,",
            "    #[account(mut, has_one = manager)] pub vault: Account<'info, Vault>,",
        )
        inline_edit = suggest_patch(inline_src, {"rule_id": "SOL-002", "line": 14})
        self.assertEqual(inline_edit["confidence"], "high")
        inline_fixed = _apply_patch(inline_src, inline_edit)
        self.assertEqual(inline_fixed.count("#[account(mut"), 1)
        self.assertIn("#[account(mut, has_one = manager, has_one = authority)] pub vault:", inline_fixed)

        # Multi-line attribute without trailing comma gets valid comma before inserted has_one
        multiline_src = single_line.replace(
            "    #[account(mut, has_one = manager)]",
            "    #[account(\n        mut,\n        has_one = manager\n    )]",
        )
        ml_edit = suggest_patch(multiline_src, {"rule_id": "SOL-002", "line": 18})
        self.assertEqual(ml_edit["confidence"], "high")
        ml_fixed = _apply_patch(multiline_src, ml_edit)
        self.assertEqual(ml_fixed.count("#[account("), 1)
        self.assertIn("        has_one = manager,\n        has_one = authority,\n    )]", ml_fixed)

        # Compile-check merged single-line and multi-line patches against Anchor 0.31.1 & 0.32.1
        with tempfile.TemporaryDirectory(prefix="solguard-sol002-ripple-") as tmp:
            crate = pathlib.Path(tmp)
            (crate / "src").mkdir()
            for version, fixture in (("0.31.1", FIXTURE), ("0.32.1", FIXTURE / "anchor-0.32.1")):
                for name in ("Cargo.toml", "Cargo.lock"):
                    shutil.copyfile(fixture / name, crate / name)
                for label, code in (("single", fixed), ("inline", inline_fixed), ("multiline", ml_fixed)):
                    with self.subTest(anchor=version, form=label):
                        res = _cargo_check(code, crate)
                        self.assertEqual(res.returncode, 0, (res.stderr or res.stdout)[-4000:])

    def test_existing_has_one_authority_never_duplicates_attribute(self) -> None:
        raw_auth = """use anchor_lang::prelude::*;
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
        edit = suggest_patch(raw_auth, {"rule_id": "SOL-002", "line": 7})
        self.assertEqual(edit["confidence"], "medium")
        fixed = _apply_patch(raw_auth, edit)
        self.assertEqual(fixed.count("#[account(mut, has_one = authority)]"), 1)
        self.assertIn("pub authority: Signer<'info>,", fixed)
        self.assertNotIn("UncheckedAccount", fixed)

        typed_nonsigner = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Update<'info> {
    pub authority: Account<'info, Profile>,
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
}
#[account]
pub struct Profile { pub id: u64 }
#[account]
pub struct Vault { pub authority: Pubkey }
"""
        manual = suggest_patch(typed_nonsigner, {"rule_id": "SOL-002", "line": 6})
        self.assertEqual(manual["confidence"], "low")
        self.assertEqual(manual["patched_lines"], [])
        self.assertEqual(manual["unified_diff"], "")

    def test_init_if_needed_returns_manual_guidance_not_broken_has_one(self) -> None:
        src = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct InitOrMut<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(init_if_needed, payer = authority, space = 8 + 64)]
    pub vault: Account<'info, Vault>,
    pub system_program: Program<'info, System>,
}
#[account]
pub struct Vault { pub authority: Pubkey }
"""
        edit = suggest_patch(src, {"rule_id": "SOL-002", "line": 7})
        self.assertEqual(edit["confidence"], "low")
        self.assertEqual(edit["patched_lines"], [])
        self.assertEqual(edit["unified_diff"], "")
        self.assertIn("init_if_needed", edit["summary"])


if __name__ == "__main__":
    unittest.main()
