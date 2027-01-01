"""Round 003 release contracts for the public artifacts and verification gate."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class ReleaseContracts(unittest.TestCase):
    def test_cargo_checks_do_not_use_a_shared_temporary_home(self):
        # Cargo reads configuration as well as caches from its home directory.
        for file in ('verify.sh', 'tests/test_quickfix_compile.py'):
            for line in (ROOT / file).read_text().splitlines():
                if 'CARGO_HOME' in line:
                    self.assertNotIn('/tmp/', line, file)

    def test_missing_cargo_reports_quick_fix_prerequisite_even_with_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("verify.sh", "rust_engine_bridge.py"):
                shutil.copyfile(ROOT / name, root / name)
            (root / "python3").symlink_to(sys.executable)
            (root / "dirname").symlink_to(shutil.which("dirname"))
            result = subprocess.run(
                [shutil.which("bash"), "verify.sh"], cwd=root, timeout=10,
                env=dict(os.environ, PATH=tmp, SOLGUARD_AST_BIN=sys.executable),
                text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Cargo", result.stderr)
            self.assertIn("Quick Fix", result.stderr)

    def test_anchor_compilation_uses_pinned_dependencies(self):
        import tomllib
        fixture = ROOT / "tests/quickfix"
        manifest = tomllib.loads((fixture / "Cargo.toml").read_text())
        lock = tomllib.loads((fixture / "Cargo.lock").read_text())
        anchor, = [pkg for pkg in lock["package"] if pkg["name"] == "anchor-lang"]
        self.assertEqual(anchor["version"], "0.31.1")
        self.assertEqual(manifest["dependencies"]["anchor-lang"], "=" + anchor["version"])

    def test_playwright_selected_before_discovery(self):
        gate = (ROOT / 'verify.sh').read_text()
        subprocess.run(['bash', '-n', 'verify.sh'], cwd=ROOT, check=True)
        self.assertLess(gate.index('import playwright.sync_api'), gate.index('unittest discover'))
        for line in gate.splitlines():
            if ' -m unittest ' in line:
                self.assertIn('"$python"', line)

    def test_six_external_tools(self):
        slide = (ROOT / 'demo_submission/DEMO_DAY_DECK.html').read_text().split('data-title="92-Case Benchmark">')[1].split('</section>')[0]
        for name in ('Sec3 X-Ray', 'Auditware Radar', 'Solana Fender', 'Anchor Sentinel', 'Solsec', 'cargo clippy', '0/92', 'IDL 0.30'):
            self.assertIn(name, slide)
