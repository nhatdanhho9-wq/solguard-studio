"""Keep the saved VS Code edit, local Anchor builds and screenshots in sync."""
from hashlib import sha256
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

from auditor import SAMPLE_VULNERABLE_VAULT, audit_anchor_source
from patch_suggester import suggest_patch

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
VSIX = ROOT / "vscode-extension/solguard-vscode-2.0.0.vsix"


class VSCodeProof(unittest.TestCase):
    def test_saved_edit_matches_the_compiled_vault(self):
        source = SAMPLE_VULNERABLE_VAULT
        filename = "vulnerable_vault.rs"
        before = audit_anchor_source(source, filename)["findings"]
        finding, = [f for f in before if f["rule_id"] == "SOL-003" and f["line"] == 14]
        patch = suggest_patch(source, finding)
        self.assertEqual((patch["start_line"], patch["end_line"]), (14, 14))
        replacement, = patch["patched_lines"]
        self.assertIn("vault.balance.checked_sub(amount)", replacement)
        self.assertNotIn("ErrorCode::MathOverflow", replacement)
        lines = source.split("\n")
        lines[13] = replacement
        saved = "\n".join(lines)
        after = audit_anchor_source(saved, filename)["findings"]
        self.assertEqual([f for f in before if f != finding], after)

        proof = json.loads((EVIDENCE / "vscode-quick-fix.json").read_text())
        self.assertEqual(proof["before_sha256"], sha256(source.encode()).hexdigest())
        self.assertEqual(proof["saved_line_14"], replacement)
        self.assertEqual(proof["vsix_sha256"], sha256(VSIX.read_bytes()).hexdigest())
        self.assertEqual((proof["diagnostics_before"], proof["diagnostics_after"]), (len(before), len(after)))
        with ZipFile(VSIX) as archive:
            self.assertEqual(proof["installed"], {
                name: sha256(archive.read(name)).hexdigest()
                for name in archive.namelist() if name.endswith((".js", ".py"))
            })
        self.assertEqual({b["anchor_lang"] for b in proof["builds"]}, {"0.31.1", "0.32.1"})
        for build in proof["builds"]:
            self.assertEqual(build["exit_code"], 0)
            self.assertEqual(build["source_sha256"], sha256(saved.encode()).hexdigest())
        self.assertEqual(proof["screenshots"], {
            name: sha256((EVIDENCE / name).read_bytes()).hexdigest()
            for state in ("ready", "installed", "hover", "quick-fix", "fixed")
            for name in [f"vscode-{state}-1440x900.png"]
        })


    def test_saved_close_vault_is_an_independent_edit(self):
        source = SAMPLE_VULNERABLE_VAULT
        filename = "vulnerable_vault.rs"
        item, = [f for f in audit_anchor_source(source, filename)["findings"]
                 if f["rule_id"] == "SOL-002" and f["line"] == 48]
        patch = suggest_patch(source, item)
        lines = source.split("\n")
        lines[patch["start_line"] - 1:patch["end_line"]] = patch["patched_lines"]
        saved = "\n".join(lines)
        proof = json.loads((EVIDENCE / "vscode-quick-fix.json").read_text())["close_vault"]
        after = audit_anchor_source(saved, filename)["findings"]
        self.assertEqual(proof["diagnostics_after"], len(after))
        self.assertFalse(any("CloseVault.vault" in f["title"] and f["rule_id"] == "SOL-002" for f in after))
        self.assertEqual({b["anchor_lang"] for b in proof["builds"]}, {"0.31.1", "0.32.1"})
        for build in proof["builds"]:
            self.assertEqual(build["exit_code"], 0)
            self.assertEqual(build["source_sha256"], sha256(saved.encode()).hexdigest())
        for name in ("vscode-authority-1440x900.png", "vscode-close-1440x900.png"):
            self.assertEqual(proof["screenshots"][name], sha256((EVIDENCE / name).read_bytes()).hexdigest())
