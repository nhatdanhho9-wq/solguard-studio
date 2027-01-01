"""Round 003 release contracts for the public artifacts and verification gate."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent


class ReleaseContracts(unittest.TestCase):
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
