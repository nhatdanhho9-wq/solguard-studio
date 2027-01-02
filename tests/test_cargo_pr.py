"""Exercise Cargo-only PRs with real Git history, both engines and the CI shell steps."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

from rust_engine_bridge import find_rust_engine_bin

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure/src/lib.rs"
WORKSPACE = '[workspace]\nmembers = ["programs/*"]\n'
PACKAGE = '[package]\nname = "vault"\nversion = "0.1.0"\n'
PROFILE = '[profile.release]\noverflow-checks = true\n'


class CargoPR(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.env = dict(os.environ, GITHUB_TOKEN="", GIT_CONFIG_GLOBAL=os.devnull,
                        SOLGUARD_AST_BIN=find_rust_engine_bin() or "")
        self.command("git", "init", "-q")
        self.lib = self.repo / "programs/vault/src/lib.rs"
        self.lib.parent.mkdir(parents=True)
        self.lib.write_bytes(SOURCE.read_bytes())
        self.member = self.lib.parents[1] / "Cargo.toml"
        self.member.write_text(PACKAGE)
        self.manifest = self.repo / "Cargo.toml"
        self.manifest.write_text(WORKSPACE + PROFILE)
        self.base = self.commit()

    def command(self, *args, rc=0):
        p = subprocess.run(args, env=self.env, cwd=self.repo, timeout=30, capture_output=True, text=True)
        self.assertEqual(p.returncode, rc, f"{args}: {p.stderr} {p.stdout}")
        return p.stdout

    def commit(self):
        self.command("git", "add", "--", "programs")
        if self.manifest.exists():
            self.command("git", "add", "--", "Cargo.toml")
        else:
            self.command("git", "add", "-u")
        self.command("git", "-c", "user.name=Tests", "-c", "user.email=test@example.org", "commit", "-qm", "PR")
        return self.command("git", "rev-parse", "HEAD").strip()

    def review(self, engine, rc, threshold="high"):
        return json.loads(self.command(sys.executable, ROOT / "pr_comment_bot.py", "programs",
                                       "--engine", engine, "--base-ref", self.base, "--dry-run",
                                       "--fail-on", threshold, rc=rc))

    def assert_new_high(self, payload):
        self.assertTrue(payload["metadata"]["has_blocking"])
        self.assertEqual(payload["event"], "REQUEST_CHANGES")
        self.assertIn("SOL-003", payload["body"])
        self.assertIn("programs/vault/src/lib.rs:6", payload["body"])
        self.assertEqual(payload["comments"], [], "Unchanged lines cannot take inline PR comments")

    def test_release_checks_disabled_in_actual_pr_workflow(self):
        workflow = (ROOT / ".github/workflows/solguard-pr-review.yml").read_text()
        self.assertIn('"**/Cargo.toml"', workflow)
        scan, review = [textwrap.dedent(block) for block in re.findall(
            r"^        run: \|\n((?:          .*\n)+)", workflow, re.M)]
        for script in ROOT.glob("*.py"):
            shutil.copyfile(script, self.repo / script.name)
        guard_policy = self.repo / "rust_engine/src/init_guard.json"
        guard_policy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "rust_engine/src/init_guard.json", guard_policy)
        self.manifest.write_text(WORKSPACE + PROFILE.replace("true", "false"))
        head = self.commit()
        self.assertEqual(self.command("git", "diff", "--name-only", self.base, head), "Cargo.toml\n")
        self.env.update(GITHUB_EVENT_NAME="pull_request", TARGET_PATH=".", FAIL_ON="high",
                        ENGINE="python", BASE_SHA=self.base, PR_HEAD_SHA=head)
        self.command("bash", "-eo", "pipefail", "-c", scan)
        report = json.loads((self.repo / "solguard-report.json").read_text())
        self.assertEqual([(f["rule_id"], f["severity"]) for f in report["findings"]], [("SOL-003", "HIGH")])
        for attributes in ("", "Cargo.toml -diff\n"):
            with self.subTest(attributes=attributes):
                (self.repo / ".git/info/attributes").write_text(attributes)
                self.assert_new_high(json.loads(self.command("bash", "-eo", "pipefail", "-c", review, rc=1)))

    def test_deleted_root_manifest_affects_nested_target_and_respects_threshold(self):
        self.manifest.unlink()
        self.commit()
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                self.assert_new_high(self.review(engine, rc=1))
                for threshold in ("critical", "none"):
                    payload = self.review(engine, rc=0, threshold=threshold)
                    self.assertFalse(payload["metadata"]["has_blocking"])
                    self.assertNotIn("Clean Pass", payload["body"])

    def test_manifest_without_text_hunks_still_compares_profiles(self):
        # Git attributes can omit the text diff even for a valid TOML file.
        (self.repo / ".gitattributes").write_text("Cargo.toml -diff\n")
        self.command("git", "add", "--", ".gitattributes")
        self.base = self.commit()
        self.manifest.write_text(WORKSPACE)
        self.commit()
        self.assertNotIn("@@", self.command("git", "diff", self.base, "HEAD", "--", "Cargo.toml"))
        self.assert_new_high(self.review("python", rc=1))

    def test_member_profile_ignored_by_workspace_does_not_reblock_old_high(self):
        self.manifest.write_text(WORKSPACE)
        self.base = self.commit()
        self.member.write_text(PACKAGE + PROFILE)
        self.commit()
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, rc=0)
                self.assertEqual(payload["metadata"]["total_findings"], 1)
                self.assertFalse(payload["metadata"]["has_blocking"])
                self.assertEqual(payload["comments"], [])
                self.assertNotIn("Clean Pass", payload["body"])

    def test_nested_manifests_swapping_profiles_are_compared_per_location(self):
        # One HIGH and one suppression before and after, but on opposite files.
        self.manifest.unlink()
        self.member.write_text(PACKAGE + PROFILE)
        other = self.repo / "programs/other"
        (other / "src").mkdir(parents=True)
        (other / "src/lib.rs").write_bytes(SOURCE.read_bytes())
        sibling = other / "Cargo.toml"
        sibling.write_text(PACKAGE.replace("vault", "other"))
        self.base = self.commit()
        self.member.write_text(PACKAGE)
        sibling.write_text(sibling.read_text() + PROFILE)
        self.commit()
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, rc=1)
                self.assert_new_high(payload)
                self.assertEqual(payload["metadata"]["total_findings"], 1)
                self.assertEqual(payload["metadata"]["sol003_suppressed"], 1)

    def test_new_suppression_is_review_not_pass(self):
        self.manifest.write_text(WORKSPACE)
        self.base = self.commit()
        self.manifest.write_text(WORKSPACE + PROFILE)
        self.commit()
        for engine in ("python", "rust-syn"):
            with self.subTest(engine=engine):
                payload = self.review(engine, rc=1)
                self.assertIn("REVIEW", payload["body"])
                self.assertIn("SOL-003 suppressed: 1", payload["body"])
                self.assertEqual(payload["comments"], [])
                self.assertTrue(payload["metadata"]["has_blocking"])
