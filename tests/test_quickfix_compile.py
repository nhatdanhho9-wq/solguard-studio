#!/usr/bin/env python3
"""Host gate #B3: SOL-002 and SOL-003 quick fixes must type-check on Anchor 0.31.1 and 0.32.1.

`anchor_lang::prelude::*` already defines `ErrorCode`. A patch that writes
`ErrorCode::MathOverflow` binds that framework enum, which has no such variant.
The saved line must use `ProgramError::ArithmeticOverflow` and `cargo check`
must succeed. The historical replacement must fail.
"""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from auditor import SAMPLE_VULNERABLE_VAULT, audit_anchor_source
from patch_suggester import suggest_patch

FIXTURE = pathlib.Path(__file__).resolve().parent / "quickfix"


def _line14_index(lines: list[str]) -> int:
    matches = [i for i, line in enumerate(lines) if "vault.balance - amount" in line]
    if len(matches) != 1:
        raise AssertionError(f"expected one vulnerable balance subtraction, found {matches}")
    return matches[0]


def _cargo_check(source: str, crate: pathlib.Path) -> subprocess.CompletedProcess[str]:
    (crate / "src" / "lib.rs").write_text(source, encoding="utf-8")
    # Inherit Cargo's normal per-user config and cache. The build itself is disposable.
    env = dict(os.environ, CARGO_TARGET_DIR=str(crate / "target"), CARGO_TERM_COLOR="never")
    if env.get("SOLGUARD_CARGO_HOME"):
        env["CARGO_HOME"] = env["SOLGUARD_CARGO_HOME"]
    command = ["cargo", "check", "--locked"]
    return subprocess.run(command, cwd=crate, env=env, text=True, capture_output=True, timeout=300)


class QuickFixCompiles(unittest.TestCase):
    def test_close_vault_requires_a_local_signer(self):
        source = SAMPLE_VULNERABLE_VAULT
        for sample in (source, source.replace("#[account(mut)]\n    pub vault", "#[account(mut)] pub vault"),
                       source.replace("'info", "'ctx")):
            finding, = [f for f in audit_anchor_source(sample, "vault.rs")["findings"]
                        if f["rule_id"] == "SOL-002" and "CloseVault.vault" in f["title"]]
            edit = suggest_patch(sample, finding)
            lifetime = "'ctx" if "'ctx" in sample else "'info"
            self.assertIn(f"pub authority: Signer<{lifetime}>,", edit["github_suggestion"])
            self.assertIn("has_one = authority", edit["github_suggestion"])
            self.assertEqual(edit["confidence"], "medium")
            self.assertIn("client", edit["summary"].lower())
        # A state field in an unrelated struct cannot authorize a new signer.
        unknown = source.replace("pub authority: Pubkey,", "pub manager: Pubkey,")
        patch = suggest_patch(unknown, {"rule_id": "SOL-002", "line": 48})
        self.assertFalse(patch["patched_lines"])
        self.assertFalse(patch["unified_diff"])
        self.assertFalse(patch["github_suggestion"])

    def test_line14_program_error_compiles_and_mathoverflow_does_not(self) -> None:
        source = SAMPLE_VULNERABLE_VAULT
        if not source.endswith("\n"):
            source += "\n"
        lines = source.splitlines()
        index = _line14_index(lines)
        self.assertEqual(index + 1, 14)
        finding = next(
            item
            for item in audit_anchor_source(source, "vulnerable_vault.rs")["findings"]
            if item["rule_id"] == "SOL-003" and item["line"] == 14
        )
        patch = suggest_patch(source, finding)
        self.assertEqual((patch["start_line"], patch["end_line"]), (14, 14))
        replacement, = patch["patched_lines"]
        self.assertIn("checked_sub(amount)", replacement)
        self.assertIn("anchor_lang::prelude::ProgramError::ArithmeticOverflow", replacement)
        self.assertNotIn("ErrorCode::MathOverflow", replacement)

        fixed = lines.copy()
        fixed[index] = replacement
        self.assertEqual(fixed[:index] + fixed[index + 1 :], lines[:index] + lines[index + 1 :])
        self.assertIn("vault.total_withdrawn + amount", fixed[index + 1])

        indent = re.match(r"\s*", lines[index]).group(0)
        broken = lines.copy()
        broken[index] = (
            f"{indent}vault.balance = vault.balance.checked_sub(amount)"
            ".ok_or(ErrorCode::MathOverflow)?;"
        )

        with tempfile.TemporaryDirectory(prefix="solguard-qf-") as temp:
            crate = pathlib.Path(temp)
            (crate / "src").mkdir()
            # Compile the exact first edit and then both addition edits, including
            # the lamport dereference where reusing the LHS would borrow twice.
            all_fixed = fixed.copy()
            findings = audit_anchor_source(source, "vulnerable_vault.rs")["findings"]
            for line in (15, 31):
                item, = [f for f in findings if f["rule_id"] == "SOL-003" and f["line"] == line]
                addition = suggest_patch(source, item)
                self.assertEqual((addition["start_line"], addition["end_line"]), (line, line))
                replacement, = addition["patched_lines"]
                self.assertIn(".checked_add(", replacement)
                all_fixed[line - 1] = replacement

            # Apply only the CloseVault edit. Signers from Withdraw are out of scope.
            close, = [f for f in findings if f["rule_id"] == "SOL-002" and f["line"] == 48]
            edit = suggest_patch(source, close)
            start, end = edit["start_line"] - 1, edit["end_line"]
            close_fixed = lines[:start] + edit["patched_lines"] + lines[end:]
            self.assertEqual(close_fixed[:46], lines[:46])
            self.assertEqual(close_fixed.count("    pub authority: Signer<'info>,"), 1)
            missing = lines.copy()
            missing[46] = "    #[account(mut, has_one = authority)]"

            for version, fixture in (("0.31.1", FIXTURE), ("0.32.1", FIXTURE / "anchor-0.32.1")):
                for name in ("Cargo.toml", "Cargo.lock"):
                    shutil.copyfile(fixture / name, crate / name)
                for edits, program in (("14", fixed), ("14,15,31", all_fixed), ("48", close_fixed)):
                    with self.subTest(anchor=version, lines=edits):
                        good = _cargo_check("\n".join(program) + "\n", crate)
                        self.assertEqual(good.returncode, 0, (good.stderr or good.stdout)[-4000:])
                        self.assertNotIn("could not compile", good.stderr + good.stdout)

                unbound = _cargo_check("\n".join(missing) + "\n", crate)
                self.assertNotEqual(unbound.returncode, 0)
                self.assertIn("cannot find value `authority`", unbound.stderr)
                bad = _cargo_check("\n".join(broken) + "\n", crate)
                noise = (bad.stderr or "") + (bad.stdout or "")
                self.assertNotEqual(bad.returncode, 0, "ErrorCode::MathOverflow compiled, which hides #B3")
                self.assertIn("error[E0599]", noise)
                self.assertIn("MathOverflow", noise)
                self.assertIn("ErrorCode", noise)


if __name__ == "__main__":
    unittest.main()
