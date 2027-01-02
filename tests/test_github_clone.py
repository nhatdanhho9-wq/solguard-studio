"""Public repository errors must explain how to recover without echoing Git diagnostics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from github_auditor import audit_github_repo


class GitHubCloneErrors(unittest.TestCase):
    def test_malformed_scope_rejected_before_cloning(self):
        with patch("github_auditor.subprocess.run") as run:
            for url, branch, subdir in (
                ("https://[broken/vault", "", ""),
                ("https://github.com/example/vault/pull/123", "", ""),
                ("example/vault", "feature//missing", ""),
                ("example/vault", "", "src\x00file"),
                ("example/vault", "", "x" * 5000),
                ("example/vault", "", "src/" * 1025),
                ("example/vault", "", "src/\ud800"),
                ("example/vault", "", "src/\udcff"),
            ):
                with self.subTest(url=url, branch=branch, length=len(subdir)):
                    result = audit_github_repo(url, branch, subdir)
                    self.assertFalse(result["ok"])
                    self.assertIn("error", result)
                    run.assert_not_called()

    def test_missing_git_and_timeout_return_safe_retry_instructions(self):
        for failure in (FileNotFoundError("/private-path/git"), subprocess.TimeoutExpired("git", 45)):
            with self.subTest(failure=failure), patch("github_auditor.subprocess.run", side_effect=failure):
                response = audit_github_repo("example/vault")
                self.assertFalse(response["ok"])
                self.assertIn("try again", response["error"])
                self.assertNotIn("private-path", response["error"])

    def failed_clone(self, stderr):
        result = subprocess.CompletedProcess(["git"], 128, stdout="", stderr=stderr)
        with patch("github_auditor.subprocess.run", return_value=result) as run:
            response = audit_github_repo("example/vault", branch="main")
        run.assert_called_once()
        self.assertFalse(response["ok"])
        self.assertNotRegex(response["error"], r"(?i)fatal:|authentication|username|private-path|https://")
        return response["error"]

    def test_missing_or_private_does_not_ask_for_credentials(self):
        for diagnostic in (
            "remote: Repository not found.\nfatal: Authentication failed for 'https://github.com/example/vault.git/'",
            "fatal: Authentication failed",
            "fatal: could not read Username for 'https://github.com': terminal prompts disabled",
            "fatal: repository 'https://github.com/example/vault.git/' not found",
            "fatal: unable to access 'https://github.com/example/vault.git/': The requested URL returned error: 404",
            "remote: HTTP 401\nfatal: could not read from remote repository.",
        ):
            with self.subTest(stderr=diagnostic):
                self.assertIn("not found or private", self.failed_clone(diagnostic))

    def test_unknown_and_transport_errors_do_not_leak_or_blame_the_repo(self):
        for diagnostic in ("", "fatal: /private-path/details", "Could not resolve host: github.com",
                           "SSL certificate problem", "The requested URL returned error: 503",
                           "remote: rate limit exceeded\nThe requested URL returned error: 403"):
            with self.subTest(stderr=diagnostic):
                message = self.failed_clone(diagnostic)
                self.assertNotIn("not found or private", message)
                self.assertIn("try again", message.lower())

    def test_real_missing_branch_then_default_branch_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
            (repo / "lib.rs").write_text("pub fn hello() {}\n")
            subprocess.run(["git", "add", "lib.rs"], cwd=repo, check=True)
            subprocess.run(["git", "-c", "user.name=Tests", "-c", "user.email=test@example.org",
                            "commit", "-qm", "Initial source"], cwd=repo, check=True)
            with patch.dict(os.environ, GIT_CONFIG_COUNT="1", GIT_ALLOW_PROTOCOL="file",
                            GIT_CONFIG_KEY_0=f"url.{repo.as_uri()}.insteadOf",
                            GIT_CONFIG_VALUE_0="https://github.com/example/vault.git"):
                failed = audit_github_repo("example/vault", branch="missing/ref")
                self.assertFalse(failed["ok"])
                self.assertIn("Branch or tag not found", failed["error"])
                self.assertIn("default branch", failed["error"])
                self.assertNotIn(tmp, failed["error"])
                retry = audit_github_repo("example/vault")
                self.assertTrue(retry["ok"], retry)
                self.assertEqual(retry["repo"]["branch"], "main")
