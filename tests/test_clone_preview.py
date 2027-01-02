"""Exercise the judge's README clone and Tab 5 preview with real, offline Git history."""
import html
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
URL = "https://github.com/nhatdanhho9-wq/solguard-studio.git"


class ClonePreview(unittest.TestCase):
    def test_readme_clone_supports_tab_five_and_shallow_recovery(self):
        readme = (ROOT / "README.md").read_text()
        first = readme.split("```bash\n", 1)[1].split("```", 1)[0].splitlines()
        clone = shlex.split(first[0])
        self.assertEqual(clone[:2], ["git", "clone"])
        self.assertEqual(clone[-1], URL)
        self.assertEqual(first[1], "cd solguard-studio")
        slide = (ROOT / "demo_submission/DEMO_DAY_DECK.html").read_text()
        strip = slide.split('id="quickCommand">', 1)[1].split("</div>", 1)[0]
        steps = html.unescape(re.sub("<[^>]+>", "", strip)).split(" && ")
        self.assertEqual(steps[:2], first[:2])
        tab = (ROOT / "index.html").read_text().split("GitHub PR bot · Preview locally", 1)[1].split("</details>", 1)[0]
        command = re.sub("<[^>]+>", "", re.search(r"<code>(.*?)</code>", tab)[1])
        self.assertEqual(command, "python3 pr_comment_bot.py --base-ref HEAD~1 --dry-run")

        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            origin = parent / "origin.git"
            origin.mkdir()
            env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                       GIT_ALLOW_PROTOCOL="file", GIT_CONFIG_COUNT="1", GITHUB_TOKEN="",
                       GIT_CONFIG_KEY_0=f"url.{origin.as_uri()}.insteadOf", GIT_CONFIG_VALUE_0=URL)

            def run(cwd, *args, rc=0):
                result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, rc, result.stderr + result.stdout)
                return result.stdout

            run(origin, "git", "init", "-q")
            for script in ROOT.glob("*.py"):
                shutil.copyfile(script, origin / script.name)
            guard_policy = origin / "rust_engine/src/init_guard.json"
            guard_policy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "rust_engine/src/init_guard.json", guard_policy)
            source = origin / "lib.rs"
            for rev in ("first", "second"):
                source.write_text(f"fn {rev}() {{}}\n")
                run(origin, "git", "add", "--", "*.py", "rust_engine/src/init_guard.json", "lib.rs")
                run(origin, "git", "-c", "user.name=Tests", "-c", "user.email=test@example.org",
                    "commit", "-qm", rev)
                if rev == "first":
                    self.assertEqual(run(origin, *shlex.split(command), rc=2), "")

            run(parent, *clone)
            checkout = parent / "solguard-studio"
            self.assertEqual(json.loads(run(checkout, *shlex.split(command)))["event"], "COMMENT")
            self.assertIn(command, readme)

            shallow = parent / "shallow"
            run(parent, "git", "clone", "--depth", "1", URL, shallow)
            self.assertEqual(run(shallow, *shlex.split(command), rc=2), "")
            recovery = "git fetch --deepen=1 origin"
            for text in (tab, readme):
                self.assertIn(recovery, text)
            run(shallow, *shlex.split(recovery))
            self.assertEqual(json.loads(run(shallow, *shlex.split(command)))["event"], "COMMENT")
            self.assertEqual(run(shallow, "git", "rev-parse", "HEAD~1"), run(origin, "git", "rev-parse", "HEAD~1"))
            for text in (tab, readme):
                self.assertIn("second commit", text)
            self.assertIn("**Copy command**", readme)
