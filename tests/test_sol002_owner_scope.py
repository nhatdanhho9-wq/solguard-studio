#!/usr/bin/env python3
"""SOL-002 must not offer `has_one = authority` when that name is the field itself.

A mutable `authority: Account<'info, AuthState>` has no sibling account to bind.
The Rust preview used to rewrite the attribute to `has_one = authority`, which does
not name a different account and does not compile. Manual review stays empty.
"""
from __future__ import annotations

import unittest

from rust_engine_bridge import audit_source_with_rust_engine

SELF_NAMED = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct UpdateAuth<'info> {
    #[account(mut)]
    pub authority: Account<'info, AuthState>,
}
#[account]
pub struct AuthState { pub authority: Pubkey }
"""


RAW_AUTHORITY = """use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    pub authority: AccountInfo<'info>,
}
#[account]
pub struct VaultState { pub authority: Pubkey, pub balance: u64 }
"""


class Sol002OwnerScope(unittest.TestCase):
    def test_raw_authority_preview_changes_the_signer_type(self) -> None:
        from patch_suggester import suggest_patch

        report = audit_source_with_rust_engine(RAW_AUTHORITY, "withdraw.rs")
        finding = next(item for item in report["findings"] if item["rule_id"] == "SOL-002")
        edit = suggest_patch(RAW_AUTHORITY, finding)
        joined = "\n".join(edit["patched_lines"])
        self.assertIn("has_one = authority", joined)
        self.assertIn("pub authority: Signer<'info>,", joined)
        self.assertNotIn("AccountInfo", joined)
        self.assertIn("Signer<'info>", finding["fix"])
        self.assertNotIn("seeds", finding["fix"])
        added = [
            line[1:]
            for line in finding["fix_preview"].splitlines()
            if line.startswith("+") and not line.startswith("+++")
        ]
        self.assertEqual(added, edit["patched_lines"])

    def test_rust_preview_refuses_self_has_one(self) -> None:
        report = audit_source_with_rust_engine(SELF_NAMED, "auth.rs")
        finding = next(
            item
            for item in report["findings"]
            if item["rule_id"] == "SOL-002" and "UpdateAuth.authority" in item["title"]
        )
        self.assertEqual(finding["confidence"], "LOW")
        self.assertEqual(finding["fix_preview"], "")
        self.assertNotIn("has_one = authority", finding["fix"])


if __name__ == "__main__":
    unittest.main()
