"""Run locally by default, or test an assembled image on an ephemeral host port.

  docker build -t solguard:trial .
  SOLGUARD_TEST_IMAGE=solguard:trial python3 tests/test_deploy.py -v
"""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
VSIX = "solguard-vscode-2.0.0.vsix"
ASSETS = {
    "/": "index.html",
    "/inspector": "inspector.html",
    "/pitch": "demo_submission/DEMO_DAY_DECK.html",
    f"/downloads/{VSIX}": f"vscode-extension/{VSIX}",
}


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=30).strip()


class DockerRecipe(unittest.TestCase):
    def test_stale_download_cannot_pass_readiness(self):
        # Keep the package name and version. Reproduce a partial deployment
        # without overwriting the checkout or contacting a registry.
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / VSIX
            with ZipFile(ROOT / "vscode-extension" / VSIX) as source, ZipFile(candidate, "w") as out:
                for name in source.namelist():
                    data = source.read(name)
                    if name == "extension/patch_suggester.py":
                        data += b"\n# older build\n"
                    out.writestr(name, data)
            process = subprocess.Popen(
                [sys.executable, "-c",
                 "import server, pathlib, sys; server.VSIX_PATH = pathlib.Path(sys.argv.pop()); server.main()",
                 "--port", "0", str(candidate)], cwd=ROOT, stdout=subprocess.PIPE, text=True,
                env=dict(os.environ, SOLGUARD_GPU_TRIAGE_URL="http://127.0.0.1:0"))
            self.addCleanup(process.stdout.close)
            self.addCleanup(process.wait, timeout=5)
            self.addCleanup(process.terminate)
            base = process.stdout.readline().strip().split(" live at ")[-1]
            for state in ("stale", "truncated", "missing"):
                if state == "truncated":
                    candidate.write_bytes(b"PK")
                elif state == "missing":
                    candidate.unlink()
                with self.subTest(state=state):
                    with urlopen(base + "/api/health", timeout=5) as response:
                        health = json.load(response)
                    self.assertTrue(health["ok"])
                    self.assertFalse(health["vsix_available"])
                    self.assertFalse(health["release_ready"])
                    for method in ("GET", "HEAD"):
                        with self.assertRaises(HTTPError) as exc:
                            urlopen(Request(base + "/downloads/" + VSIX, method=method), timeout=5)
                        with exc.exception as response:
                            self.assertEqual(response.code, 404 if state == "missing" else 503)

    def test_runtime_inputs_and_listener(self):
        # Fast regression guard on hosts without a daemon. The image trial
        # separately exercises the real published port and checks file bytes.
        recipe = (ROOT / "Dockerfile").read_text().replace("\\\n", " ")
        lines = recipe.rsplit("FROM ", 1)[1].splitlines()
        inputs = {src for line in lines if line.startswith("COPY ") for src in line.split()[1:-1]}
        required = {*ASSETS.values(), "server.py", "rust_engine_bridge.py", "auditor.py",
                    "github_auditor.py", "gpu_triage.py", "patch_suggester.py", "rpc_inspector.py",
                    "rust_ast.py", "solguard_cli.py", "test_solguard.py", "benchmark/results.json",
                    "benchmark/cases/", "benchmark/external/external_comparison.json",
                    "demo_submission/real_world_audit_results.json"}
        self.assertFalse(required - inputs, required - inputs)
        command = json.loads(next(line[4:] for line in lines if line.startswith("CMD [")))
        self.assertEqual(command[command.index("--host") + 1], "0.0.0.0")
        self.assertEqual(command[command.index("--port") + 1], "9188")


class Deployment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = os.environ.get("SOLGUARD_TEST_IMAGE")
        if cls.image:
            cls.cid = docker("run", "-d", "--read-only", "--tmpfs", "/tmp",
                             "--health-interval=1s", "--health-start-period=1s",
                             "-p", "127.0.0.1::9188", cls.image)
            cls.addClassCleanup(docker, "rm", "-f", cls.cid)
            cls.base = "http://" + docker("port", cls.cid, "9188/tcp")
            for _ in range(40):
                state = docker("inspect", "--format", "{{.State.Health.Status}}", cls.cid)
                if state == "healthy":
                    return
                if state == "unhealthy":
                    break
                time.sleep(.25)
            raise RuntimeError("Docker health check failed. " + docker("logs", cls.cid))
        # Keep the GPU offline even if the operator has a local daemon.
        process = subprocess.Popen(
            [sys.executable, "server.py", "--host", "127.0.0.1", "--port", "0"],
            cwd=ROOT, stdout=subprocess.PIPE, text=True,
            env=dict(os.environ, SOLGUARD_GPU_TRIAGE_URL="http://127.0.0.1:0"))
        cls.addClassCleanup(process.stdout.close)
        cls.addClassCleanup(process.wait, timeout=5)
        cls.addClassCleanup(process.terminate)
        cls.base = process.stdout.readline().strip().split(" live at ")[-1]
        if not cls.base.startswith("http://127.0.0.1:"):
            raise RuntimeError("Studio startup failed")

    def api(self, path, payload=None):
        req = Request(self.base + path, headers={"Content-Type": "application/json"},
                      data=None if payload is None else json.dumps(payload).encode())
        with urlopen(req, timeout=25) as response:
            return json.load(response)

    def test_release_assets(self):
        for route, file in ASSETS.items():
            for method in ("GET", "HEAD"):
                with self.subTest(route=route, method=method):
                    req = Request(self.base + route, method=method)
                    with urlopen(req, timeout=15) as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.url, req.full_url)
                        mime = "application/vsix" if file.endswith(".vsix") else "text/html"
                        self.assertEqual(response.headers.get_content_type(), mime)
                        data = response.read()
                        expected = (ROOT / file).read_bytes() if method == "GET" else b""
                        self.assertEqual(sha256(data).hexdigest(), sha256(expected).hexdigest())
                        if method == "GET" and route in ("/", "/inspector"):
                            self.assertIn(b'href="/pitch"', data)
                        if method == "GET" and file.endswith(".vsix"):
                            self.assertEqual(response.headers.get_filename(), VSIX)
                            self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_downloaded_scanner_without_checkout(self):
        # Run the JavaScript from the download in an empty workspace. Importing
        # the scanner from the source tree would hide missing Python modules.
        route = f"/downloads/{VSIX}"
        with urlopen(self.base + route, timeout=15) as response:
            package = response.read()
        self.assertEqual(sha256(package).digest(), sha256((ROOT / ASSETS[route]).read_bytes()).digest())
        with tempfile.TemporaryDirectory() as tmp:
            with ZipFile(BytesIO(package)) as archive:
                archive.extractall(tmp)
            workspace = Path(tmp) / "workspace"
            workspace.mkdir()
            target = workspace / "vault.rs"
            target.write_text(self.api("/api/samples")["vulnerable"], encoding="utf-8")
            script = """
                const scanner = require("../extension/out/scanner.js");
                const root = require("node:path").resolve("../extension");
                const dir = scanner.resolveSolGuardDir("", root, process.cwd());
                if (dir !== root) throw Error("No bundled auditor");
                scanner.runSolGuardScan(process.argv[1], process.argv[2], dir, "python")
                    .then(report => console.log(JSON.stringify(report)))
                    .catch(err => { console.error(err); process.exitCode = 1; });
            """
            result = subprocess.run(
                ["node", "-e", script, str(target), sys.executable], cwd=workspace,
                env=dict(os.environ, PYTHONPATH="", PYTHONNOUSERSITE="1", NODE_PATH=""),
                text=True, capture_output=True, timeout=35)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["engine"], "python-stdlib")
            # The downloaded Quick Fix must match both engines serving this sample.
            def subtraction_patch(scan):
                finding, = [f for f in scan["findings"] if f["rule_id"] == "SOL-003" and f["line"] == 14]
                return finding["patch"]["patched_lines"]

            patch = subtraction_patch(report)
            self.assertIn("checked_sub(amount)", patch[0])
            self.assertNotIn("ErrorCode::MathOverflow", patch[0])
            for engine in ("python", "rust-syn"):
                payload = {"engine": engine, "filename": target.name, "source": target.read_text()}
                self.assertEqual(subtraction_patch(self.api("/api/audit", payload)), patch)

    def test_unknown_path(self):
        for method in ("GET", "HEAD"):
            with self.assertRaises(HTTPError) as exc:
                urlopen(Request(self.base + "/pitch/missing", method=method), timeout=10)
            with exc.exception as response:
                self.assertEqual(response.code, 404)

    def test_runtime(self):
        health = self.api("/api/health")
        self.assertEqual(health["version"], "2.0.1")
        for key in ("ok", "release_ready", "inspector_enabled", "pitch_available", "vsix_available",
                    "benchmark_ready", "real_world_audits_ready", "rust_engine_available"):
            self.assertTrue(health[key], key)
        rules = self.api("/api/rules")
        self.assertEqual((len(rules["rules"]), len(rules["rust_rules"])), (13, 13))
        benchmark = self.api("/api/benchmark")
        self.assertEqual(benchmark["labeled"]["total_cases"], 92)
        self.assertTrue(benchmark["external"])
        self.assertEqual(len(self.api("/api/real-world-audits")["repos"]), 8)
        if self.image:
            self.assertNotEqual(docker("exec", self.cid, "id", "-u"), "0")
            self.assertIn("git version", docker("exec", self.cid, "git", "--version"))
        source = self.api("/api/samples")["vulnerable"]
        for engine, expected in (("python", "python-stdlib"), ("rust-syn", "solguard-ast-rust-syn-2.0")):
            with self.subTest(engine=engine):
                report = self.api("/api/audit", {"source": source, "engine": engine})
                self.assertEqual(report["engine_used"], expected)
                self.assertIn("SOL-003", {f["rule_id"] for f in report["findings"]})
        tests = self.api("/api/tests")
        self.assertTrue(tests["ok"], tests["output"])
        self.assertIn("Ran ", tests["output"])

    def test_offline_gpu(self):
        health = self.api("/api/gpu-health")
        self.assertFalse(health["ready"])
        self.assertNotIn("endpoint", health)
        result = self.api("/api/gpu-triage", {"finding": {"rule_id": "SOL-003"}})
        self.assertFalse(result["ok"])
        for item in (health, result):
            self.assertEqual(item["error"], "Local GPU unavailable.")
            self.assertNotRegex(json.dumps(item), "Errno|URLError|Connection refused|127[.]0[.]0[.]1")


if __name__ == "__main__":
    unittest.main()
