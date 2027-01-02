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
    def check_expression(self, expression, expected, template=SOURCE):
        source = template.replace("EXPR", expression)
        for engine in ENGINES:
            with self.subTest(engine=engine.__name__, expression=expression):
                report = engine(source, "vault.rs")
                self.assertFalse(report.get("parse_warnings"))
                hits = [f for f in report["findings"] if f["rule_id"] == "SOL-002"]
                self.assertEqual(len(hits), int(expected), hits)
                if expected:
                    self.assertIn("Update.vault", hits[0]["title"])
                    self.assertEqual(hits[0]["severity"], "CRITICAL")
                    self.assertNotEqual(report["security_score"], 100)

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
