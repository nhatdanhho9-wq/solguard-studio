"""Exercise the release VSIX in a clean Linux desktop, using real Monaco controls.

xvfb-run -a -s '-screen 0 1440x900x24' python3 -m unittest discover -s tests -p test_vscode_render.py -v

Set SOLGUARD_VSCODE_CLI to the distribution's bin/code if it isn't on PATH.
SOLGUARD_VSCODE_PROOF selects an empty staging directory for the PNGs and,
only after a validated live result, the gpu_triage entry in vscode-gpu.json.
REQUIRE_LIVE_GPU_TRIAGE=1 requires a live verdict. Never promote an offline toast.
"""
from datetime import datetime, timezone
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread
import time
import unittest
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

from auditor import SAMPLE_VULNERABLE_VAULT
from gpu_triage import DEFAULT_GPU_TRIAGE_URL, get_triage_health
from vsix_release import VSIX_PATH, read_vsix


DIGEST = "abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33"
FILE = "vulnerable_vault.rs"
FIX = ".checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?"
PROOF = os.getenv("SOLGUARD_VSCODE_PROOF")
REQUIRE_GPU = os.getenv("REQUIRE_LIVE_GPU_TRIAGE") == "1"


def check_release():
    data = read_vsix(VSIX_PATH)
    if not data or len(data) != 57853 or sha256(data).hexdigest() != DIGEST:
        raise AssertionError("Expected the byte-identical Demo Day VSIX and matching source")


class TriageRecorder(BaseHTTPRequestHandler):
    """Forward the VSIX's single POST unchanged. The extension host is outside Chromium CDP."""

    def do_POST(self):
        if self.path != "/triage":
            return self.send_error(404)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        target = urlsplit(DEFAULT_GPU_TRIAGE_URL)
        if target.scheme not in ("http", "https") or not target.hostname:
            raise ValueError("Expected an HTTP(S) GPU service")
        connection = HTTPSConnection if target.scheme == "https" else HTTPConnection
        upstream = connection(target.hostname, target.port, timeout=45)
        try:
            upstream.request("POST", self.path, body, {"Content-Type": "application/json"})
            response = upstream.getresponse()
            raw = response.read()
            self.server.exchanges.append((body, response.status, raw))
            self.send_response(response.status)
            self.send_header("Content-Type", response.getheader("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        finally:
            upstream.close()


def check_triage(exchange, rendered):
    request, status, raw = exchange
    finding = json.loads(request)
    if (finding["rule_id"], Path(finding["file"]).name, finding["line"]) != ("SOL-003", FILE, 14):
        raise AssertionError("Wrong finding sent to GPU")
    if status != 200:
        raise AssertionError(f"GPU request failed with HTTP {status}")
    result = json.loads(raw)
    if result.get("ok") is not True:
        raise AssertionError("GPU request failed")
    cost = result.get("cost_usd")
    if result.get("deterministic_engine_untouched") is not True or type(cost) not in (int, float) or cost != 0:
        raise AssertionError("Unexpected GPU service contract")
    # The shipped VSIX substitutes deterministic text for missing risk/fix fields.
    # Validate their origin before trusting a seemingly complete Markdown document.
    for field in ("risk_summary", "recommended_rust_fix", "model"):
        if not isinstance(result.get(field), str) or not result[field].strip():
            raise AssertionError(f"Missing live {field}")
    verdict, model, latency = result["triage_verdict"], result["model"], result["latency_ms"]
    if verdict not in ("TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"):
        raise AssertionError("Unknown GPU verdict")
    if type(latency) not in (float, int) or not 0 < latency < float("inf") or model.strip() == "local-gpu":
        raise AssertionError("Invalid GPU model or latency")
    if isinstance(latency, float) and latency.is_integer():
        latency = int(latency)  # Match JavaScript String(number).
    for value in (f"**Verdict:** `{verdict}`", f"**Model:** `{model}`", f"**Latency:** `{latency} ms`"):
        if value not in rendered:
            raise AssertionError(f"VS Code did not show {value}")
    # Monaco wraps long lines into several DOM nodes, so compare the opening
    # content of both visible sections independently of whitespace.
    compact = "".join(rendered.split())
    for heading, field in (("## Risk Summary", "risk_summary"),
                           ("## Recommended Anchor Rust Fix ```rust", "recommended_rust_fix")):
        if "".join(heading.split()) + "".join(result[field].split())[:60] not in compact:
            raise AssertionError(f"VS Code did not show live {field}")
    return {"triage_verdict": verdict, "model": model, "latency_ms": latency, "cost_usd": cost,
            "deterministic_engine_untouched": result["deterministic_engine_untouched"],
            "response_sha256": sha256(raw).hexdigest()}


class Release(unittest.TestCase):
    def test_pinned_vsix(self):
        check_release()

    def test_incomplete_gpu_response_cannot_use_editor_defaults(self):
        request = json.dumps({"rule_id": "SOL-003", "line": 14, "file": FILE})
        partial = {"ok": True, "cost_usd": 0, "deterministic_engine_untouched": True}
        for status in (404, 503):
            with self.subTest(status=status), self.assertRaisesRegex(AssertionError, f"HTTP {status}"):
                check_triage((request, status, b""), "UNKNOWN local-gpu checked_sub")
        for missing in ("risk_summary", "recommended_rust_fix", "model"):
            with self.subTest(field=missing), self.assertRaisesRegex(AssertionError, missing):
                check_triage((request, 200, json.dumps(partial).encode()), "")
            partial[missing] = "diagnostic"
        partial.update(triage_verdict="NEEDS_CONTEXT", latency_ms=1)
        with self.assertRaisesRegex(AssertionError, "VS Code did not show"):
            check_triage((request, 200, json.dumps(partial).encode()), "Deterministic diagnostics remain active.")


def stop_desktop(app):
    if app.poll() is None:
        app.terminate()
        try:
            app.wait(timeout=10)
        except subprocess.TimeoutExpired:
            app.kill()
            app.wait()


def connect(playwright, app, profile):
    port = profile / "DevToolsActivePort"
    deadline = time.monotonic() + 30
    while not port.exists():
        if app.poll() is not None or time.monotonic() > deadline:
            raise RuntimeError(f"VS Code failed to start (exit {app.poll()})")
        time.sleep(0.1)
    port_number = int(port.read_text().splitlines()[0])
    browser = playwright.chromium.connect_over_cdp(f"http://127.0.0.1:{port_number}")
    context = browser.contexts[0]
    for page in context.pages:
        if "workbench.html" in page.url:
            return page
    return context.wait_for_event("page", predicate=lambda p: "workbench.html" in p.url)


class InstalledVSIX(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cli = os.getenv("SOLGUARD_VSCODE_CLI") or shutil.which("code")
        if not cli or not os.getenv("DISPLAY"):
            message = "VS Code desktop requires bin/code and DISPLAY (use xvfb-run)"
            if PROOF or REQUIRE_GPU or os.getenv("SOLGUARD_VSCODE_CLI"):
                raise RuntimeError(message)
            raise unittest.SkipTest(message)
        check_release()
        # A stale live screenshot must never accompany a fresh offline result.
        if PROOF and Path(PROOF).exists() and any(Path(PROOF).iterdir()):
            raise RuntimeError("SOLGUARD_VSCODE_PROOF must be an empty directory")
        cli = Path(cli).resolve()
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        profile, extensions, workspace = root / "data", root / "extensions", root / "anchor-vault"
        workspace.mkdir()
        # workspaceContains activates the extension without any Rust editor open.
        (workspace / "Anchor.toml").write_text('[provider]\ncluster = "Localnet"\n')
        (workspace / FILE).write_text(SAMPLE_VULNERABLE_VAULT)
        (profile / "User").mkdir(parents=True)
        cls.health = get_triage_health()
        endpoint = DEFAULT_GPU_TRIAGE_URL
        if cls.health.get("ready") is True:
            recorder = HTTPServer(("127.0.0.1", 0), TriageRecorder)
            cls.exchanges = recorder.exchanges = []
            worker = Thread(target=recorder.serve_forever, daemon=True)
            worker.start()
            cls.addClassCleanup(recorder.server_close)
            cls.addClassCleanup(worker.join)
            cls.addClassCleanup(recorder.shutdown)
            endpoint = f"http://127.0.0.1:{recorder.server_port}"
        (profile / "User/settings.json").write_text(json.dumps({
            "solguard.engine": "python", "solguard.gpuTriageUrl": endpoint,
            "update.mode": "none", "telemetry.telemetryLevel": "off", "chat.disableAIFeatures": True,
            "workbench.startupEditor": "none", "workbench.tips.enabled": False,
            "workbench.secondarySideBar.defaultVisibility": "hidden", "window.newWindowDimensions": "maximized",
            "editor.fontSize": 16, "editor.hover.above": False, "editor.wordWrap": "on",
            "editor.minimap.enabled": False,
        }))
        env = dict(os.environ, HOME=str(root))
        for key in ("VSCODE_IPC_HOOK_CLI", "SOLGUARD_AST_BIN", "PYTHONPATH"):
            env.pop(key, None)
        args = ["--user-data-dir", profile, "--extensions-dir", extensions]
        subprocess.run([cli, *args, "--install-extension", VSIX_PATH], cwd=root, env=env, check=True, timeout=60)
        installed = extensions / "solguard-studio.solguard-vscode-2.0.0"
        with ZipFile(VSIX_PATH) as archive:
            for name in archive.namelist():
                if name.endswith((".js", ".py")):
                    if (installed / name.removeprefix("extension/")).read_bytes() != archive.read(name):
                        raise AssertionError(f"Installed payload mismatch for {name}")

        # Launch Electron directly so cleanup owns exactly this window's process.
        if os.getenv("SOLGUARD_VSCODE_NO_SANDBOX") == "1":
            args.append("--no-sandbox")
        app = subprocess.Popen([cli.parents[1] / "code", *args, "--remote-debugging-port=0",
                                "--disable-workspace-trust", "--skip-welcome", "--skip-release-notes",
                                workspace], cwd=root, env=env, stdout=subprocess.DEVNULL)
        cls.addClassCleanup(stop_desktop, app)
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        page = cls.page = connect(pw, app, profile)
        page.set_viewport_size({"width": 1440, "height": 900})
        page.set_default_timeout(15000)
        cls.status = page.locator('.statusbar-item[id="solguard-studio.solguard-vscode"]')
        expect(cls.status).to_have_text("SolGuard: Ready", timeout=30000)
        expect(cls.status).to_be_in_viewport(ratio=1)
        problems = page.locator('.statusbar-item[id="status.problems"]')
        expect(problems).to_have_text("0 0")
        expect(problems).to_be_in_viewport(ratio=1)
        expect(page.locator(".tab:visible, .view-lines:visible")).to_have_count(0)
        entry = page.locator(".explorer-viewlet").get_by_text(FILE, exact=True)
        expect(entry).to_be_visible()
        cls.capture("ready")
        entry.dblclick()
        expect(cls.status).to_contain_text("12 issue(s)", timeout=30000)
        page.keyboard.press("Control+b")
        cls.line = page.locator(".view-line").filter(has_text="vault.balance = vault.balance - amount;")
        cls.line.get_by_text("vault", exact=True).first.click()
        for _ in range(9):
            page.keyboard.press("Control+ArrowDown")

    @classmethod
    def capture(cls, state):
        if PROOF:
            folder = Path(PROOF)
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / f"vscode-{state}-1440x900.png"
            png = cls.page.screenshot(animations="disabled", scale="css")
            with path.open("xb") as output:
                output.write(png)
            digest = sha256(png).hexdigest()
            print(path, digest, flush=True)
            return {path.name: digest}

    def action(self, label):
        self.page.locator(".tab").filter(has_text=FILE).click()
        self.line.get_by_text("vault", exact=True).first.click()
        self.page.keyboard.press("Control+.")
        self.page.get_by_role("option", name=f"SolGuard: {label} [SOL-003]").click()

    def assert_text_fits(self, target, container, label):
        # A Monaco line can fit the viewport while its last token is clipped.
        # Measure the rendered glyphs against the actual scrolling container.
        expect(target).to_be_in_viewport(ratio=1)
        self.assertTrue(target.evaluate("""(el, selector) => {
            const bounds = el.closest(selector).getBoundingClientRect()
            const range = document.createRange()
            range.selectNodeContents(el)
            const rects = Array.from(range.getClientRects())
            return rects.length > 0 && rects.every(r =>
                r.left >= bounds.left && r.right <= bounds.right &&
                r.top >= bounds.top && r.bottom <= bounds.bottom)
        }""", container), f"{label} is clipped")

    def test_hover(self):
        page = self.page
        self.addCleanup(page.keyboard.press, "Escape")
        amount = self.line.get_by_text("amount", exact=True)
        amount.hover()
        widget = page.locator(".monaco-resizable-hover:visible")
        marker = widget.locator(".marker-message")
        expect(marker).to_contain_text(FIX)
        expect(widget).to_contain_text("Attack Path:")
        # Resize with the editor's own grip, as a user can at 16 px. No CSS injection.
        widget.locator(".orthogonal-edge-south .orthogonal-drag-handle.end").hover()
        page.mouse.down()
        page.mouse.move(1360, 840, steps=10)
        page.mouse.up()
        page.keyboard.press("Escape")
        amount.hover()
        expect(marker).to_contain_text(FIX)
        expect(widget).to_be_in_viewport(ratio=1)
        expect(widget).to_contain_text("Attack Path:")
        # Check the diagnostic independently of the Markdown copy of the fix.
        self.assert_text_fits(marker, ".monaco-hover-content", "SOL-003 hover diagnostic")
        self.capture("hover")

    def test_preview_unified_diff(self):
        self.action("Preview Unified Diff")
        preview = self.page.locator(".view-lines:visible")
        expect(preview).to_contain_text("SolGuard Unified Rust Patch Preview — SOL-003 (HIGH)")
        lines = preview.inner_text().replace("\xa0", " ").splitlines()
        self.assertIn(f"# File: {FILE}:14", lines)
        self.assertIn("-        vault.balance = vault.balance - amount;", lines)
        self.assertIn(f"+        vault.balance = vault.balance{FIX};", lines)
        for token in ("vault.balance - amount;", FIX):
            line = preview.locator(".view-line").filter(has_text=token)
            self.assert_text_fits(line, ".editor-scrollable", "SOL-003 preview")
        expect(self.page.locator(".notification-toast:visible")).to_have_count(0, timeout=15000)
        self.capture("preview")

    def test_triage_local_gpu(self):
        health = self.health
        self.action("Local GPU AI Triage")
        warning = self.page.locator(".notification-toast").filter(has_text="SolGuard Local GPU Triage unavailable")
        editor = self.page.locator(".view-lines:visible").filter(has_text="SolGuard Local GPU AI Triage — SOL-003")
        expect(warning.or_(editor)).to_be_visible(timeout=55000)
        if warning.is_visible():
            expect(warning).to_contain_text("Deterministic diagnostics remain active.")
            expect(self.status).to_contain_text("12 issue(s)")
            message = warning.locator(".notification-list-item-message")
            if message.evaluate("el => el.scrollWidth > el.clientWidth"):
                warning.hover()
                warning.get_by_role("button", name="Expand Notification").click()
            expect(message).to_be_in_viewport(ratio=1)
            self.assertTrue(message.evaluate("el => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight"))
            self.capture("gpu-offline")
            reason = "UNVERIFIED GPU: " + warning.inner_text()
            if REQUIRE_GPU or health.get("ready"):
                self.fail(reason)
            self.skipTest(reason)

        self.assertIs(health.get("ready"), True)
        self.assertIn("RTX 3060", health["gpu"]["gpu_name"])
        self.assertIs(health["deterministic_engine_untouched"], True)
        self.assertEqual(health["cost_usd"], 0)
        text = editor.inner_text().replace("\xa0", " ")
        self.assertEqual(len(self.exchanges), 1, "Expected one VSIX inference request")
        result = check_triage(self.exchanges[0], text)
        for token in ("**Verdict:**", "**Latency:**", "## Risk Summary", "## Recommended Anchor Rust Fix"):
            line = editor.locator(".view-line").filter(has_text=token)
            self.assert_text_fits(line, ".editor-scrollable", token)
        screenshots = self.capture("gpu")
        if PROOF:
            result.update(utc=datetime.now(timezone.utc).isoformat(), status="verified", verified=True,
                          gpu_name=health["gpu"]["gpu_name"], rule_id="SOL-003", file=FILE, line=14,
                          vsix_sha256=DIGEST, screenshots=screenshots)
            with (Path(PROOF) / "vscode-gpu.json").open("x") as output:
                json.dump(result, output, indent=2)
                output.write("\n")
