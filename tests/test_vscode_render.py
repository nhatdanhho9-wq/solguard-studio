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
import re
import shutil
import subprocess
import tempfile
from threading import Thread
import time
import unittest
from urllib.parse import urlsplit
import urllib.request
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

from auditor import SAMPLE_VULNERABLE_VAULT
from gpu_triage import DEFAULT_GPU_TRIAGE_URL, get_triage_health
from vsix_release import VSIX_PATH, read_vsix


DIGEST = "9e1b97bb9674c98e9333ce00e3b6c63cd432cbf9fd797beb7382a69cddb31fd9"
VSIX_BYTES = 101163
FILE = "vulnerable_vault.rs"
REVIEW_FILE = "review_scope.rs"
REVIEW_SOURCE = "// Pending Anchor module — no complete Rust declarations yet\nimplementation;\n"
FIX = ".checked_sub(amount).ok_or(anchor_lang::prelude::ProgramError::ArithmeticOverflow)?"
EXPECTED_RUST_LINE = f"vault.balance = vault.balance{FIX};"
PROOF = os.getenv("SOLGUARD_VSCODE_PROOF")
REQUIRE_GPU = os.getenv("REQUIRE_LIVE_GPU_TRIAGE") == "1"
PROSE_PREFIX_RE = re.compile(r"^(?:Use|Add|Ensure|Replace|Set|Verify|Check|Upgrade)\b", re.I)


def check_release():
    data = read_vsix(VSIX_PATH)
    if not data or len(data) != VSIX_BYTES or sha256(data).hexdigest() != DIGEST:
        raise AssertionError("Expected the byte-identical Demo Day VSIX and matching source")


def _is_studio_proxy(url: str) -> bool:
    return urlsplit(url).path.rstrip("/").endswith("/api/gpu-triage")


def probe_gpu_health(base_url: str = DEFAULT_GPU_TRIAGE_URL) -> dict:
    if _is_studio_proxy(base_url):
        parts = urlsplit(base_url)
        health_url = f"{parts.scheme}://{parts.netloc}/api/health"
        req = urllib.request.Request(
            health_url,
            headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0 SolGuard-VSCode/2.0.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            gpu = data.get("gpu_triage") or {}
            return {
                "ready": bool(gpu.get("ready")),
                "status": gpu.get("status", "offline"),
                "model": gpu.get("model"),
                "cost_usd": gpu.get("cost_usd", 0.0),
                "deterministic_engine_untouched": True,
                "gpu": {"gpu_name": gpu.get("gpu_name", "")},
            }
        except Exception as exc:
            return {
                "ready": False,
                "status": "offline",
                "error": f"{type(exc).__name__}: {exc}",
                "deterministic_engine_untouched": True,
                "cost_usd": 0.0,
            }
    return get_triage_health(base_url)


class TriageRecorder(BaseHTTPRequestHandler):
    """Forward the VSIX's single POST unchanged. The extension host is outside Chromium CDP."""

    def log_message(self, *args):
        return

    def do_POST(self):
        target = urlsplit(self.server.upstream_url)
        expected_path = "/api/gpu-triage" if _is_studio_proxy(self.server.upstream_url) else "/triage"
        if self.path != expected_path:
            return self.send_error(404)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if target.scheme not in ("http", "https") or not target.hostname:
            raise ValueError("Expected an HTTP(S) GPU service")
        connection = HTTPSConnection if target.scheme == "https" else HTTPConnection
        upstream = connection(target.hostname, target.port, timeout=60)
        try:
            upstream.request(
                "POST",
                expected_path,
                body,
                {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "Mozilla/5.0 SolGuard-VSCode/2.0.0",
                },
            )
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


def check_triage(exchange, rendered: str, rust_code: str = ""):
    request, status, raw = exchange
    payload = json.loads(request)
    finding = payload["finding"] if isinstance(payload.get("finding"), dict) else payload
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
    for field in ("risk_summary", "recommended_rust_fix", "model"):
        if not isinstance(result.get(field), str) or not result[field].strip():
            raise AssertionError(f"Missing live {field}")
    verdict, model, latency = result["triage_verdict"], result["model"], result["latency_ms"]
    if verdict not in ("TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE", "NEEDS_CONTEXT"):
        raise AssertionError("Unknown GPU verdict")
    if type(latency) not in (float, int) or not 0 < latency < float("inf") or model.strip() == "local-gpu":
        raise AssertionError("Invalid GPU model or latency")
    if isinstance(latency, float) and latency.is_integer():
        latency = int(latency)
    for token in (verdict, model, f"{latency} ms", "$0.00", "Risk Summary", "Recommended Anchor Rust Fix"):
        if token not in rendered:
            raise AssertionError(f"VS Code did not show {token}")
    compact = "".join(rendered.replace("`", "").split())
    for field in ("risk_summary", "recommended_rust_fix"):
        snippet = "".join(result[field].replace("`", "").split())[:60]
        if snippet not in compact:
            raise AssertionError(f"VS Code did not show live {field}")
    clean_rust = rust_code.strip()
    if not clean_rust:
        raise AssertionError("VS Code did not render a copy-pasteable Rust code block")
    if "`" in clean_rust or PROSE_PREFIX_RE.match(clean_rust):
        raise AssertionError(f"Rust code block contains Markdown backticks or English prose: {clean_rust!r}")
    if clean_rust != EXPECTED_RUST_LINE:
        raise AssertionError(f"Unexpected Rust code block: {clean_rust!r}")
    return {
        "triage_verdict": verdict,
        "model": model,
        "latency_ms": latency,
        "cost_usd": cost,
        "deterministic_engine_untouched": result["deterministic_engine_untouched"],
        "response_sha256": sha256(raw).hexdigest(),
        "rendered_in_webview": True,
        "rust_block": clean_rust,
    }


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
        rendered_ok = (
            "NEEDS_CONTEXT diagnostic 1 ms $0.00 Risk Summary diagnostic "
            "AI Fix Guidance diagnostic Recommended Anchor Rust Fix"
        )
        with self.assertRaisesRegex(AssertionError, "backticks or English prose"):
            check_triage(
                (request, 200, json.dumps(partial).encode()),
                rendered_ok,
                "Use `.checked_sub(amount)` in `Cargo.toml`.",
            )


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
        if PROOF and Path(PROOF).exists() and any(Path(PROOF).iterdir()):
            raise RuntimeError("SOLGUARD_VSCODE_PROOF must be an empty directory")
        cli = Path(cli).resolve()
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        profile, extensions, workspace = root / "data", root / "extensions", root / "anchor-vault"
        cls.workspace = workspace
        workspace.mkdir()
        (workspace / "Anchor.toml").write_text('[provider]\ncluster = "Localnet"\n')
        (workspace / FILE).write_text(SAMPLE_VULNERABLE_VAULT)
        (profile / "User").mkdir(parents=True)
        upstream_url = os.getenv("SOLGUARD_GPU_TRIAGE_URL", DEFAULT_GPU_TRIAGE_URL)
        cls.health = probe_gpu_health(upstream_url)
        cls.is_studio_proxy = _is_studio_proxy(upstream_url)
        endpoint = upstream_url
        if cls.health.get("ready") is True:
            recorder = HTTPServer(("127.0.0.1", 0), TriageRecorder)
            recorder.upstream_url = upstream_url
            cls.exchanges = recorder.exchanges = []
            worker = Thread(target=recorder.serve_forever, daemon=True)
            worker.start()
            cls.addClassCleanup(recorder.server_close)
            cls.addClassCleanup(worker.join)
            cls.addClassCleanup(recorder.shutdown)
            suffix = "/api/gpu-triage" if cls.is_studio_proxy else ""
            endpoint = f"http://127.0.0.1:{recorder.server_port}{suffix}"
        cls.endpoint = endpoint
        (profile / "User/settings.json").write_text(json.dumps({
            "solguard.engine": "python", "solguard.gpuTriageUrl": endpoint,
            "update.mode": "none", "telemetry.telemetryLevel": "off", "chat.disableAIFeatures": True,
            "workbench.startupEditor": "none", "workbench.tips.enabled": False,
            "workbench.secondarySideBar.defaultVisibility": "hidden", "window.newWindowDimensions": "maximized",
            "window.dialogStyle": "custom",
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

    def action(self, label, exact=True):
        self.page.locator(".tab").filter(has_text=FILE).click()
        self.line.get_by_text("vault", exact=True).first.click()
        self.page.keyboard.press("Control+.")
        if exact:
            self.page.get_by_role("option", name=f"SolGuard: {label} [SOL-003]").click()
        else:
            self.page.get_by_role("option", name=re.compile(re.escape(label))).first.click()

    def assert_text_fits(self, target, container, label):
        # Monaco can replace a line between the viewport check and measurement.
        # Re-resolve only a detached line. Clipped or misplaced text still fails.
        measure = """(el, selector) => {
            if (!el.isConnected) return null
            const bounds = el.closest(selector)?.getBoundingClientRect()
            if (!bounds) return false
            const range = document.createRange()
            range.selectNodeContents(el)
            const rects = Array.from(range.getClientRects())
            return rects.length > 0 && rects.every(r =>
                r.left >= bounds.left && r.right <= bounds.right &&
                r.top >= bounds.top && r.bottom <= bounds.bottom)
        }"""
        for _ in range(3):
            expect(target).to_be_in_viewport(ratio=1)
            fits = target.evaluate(measure, container)
            if fits is not None:
                self.assertTrue(fits, f"{label} is clipped or outside {container}")
                return
        self.fail(f"{label} kept detaching during measurement")

    def test_hover(self):
        page = self.page
        self.addCleanup(page.keyboard.press, "Escape")
        amount = self.line.get_by_text("amount", exact=True)
        amount.hover()
        widget = page.locator(".monaco-resizable-hover:visible")
        marker = widget.locator(".marker-message")
        expect(marker).to_contain_text(FIX)
        expect(widget).to_contain_text("Attack Path:")
        widget.locator(".orthogonal-edge-south .orthogonal-drag-handle.end").hover()
        page.mouse.down()
        page.mouse.move(1360, 840, steps=10)
        page.mouse.up()
        page.keyboard.press("Escape")
        amount.hover()
        expect(marker).to_contain_text(FIX)
        expect(widget).to_be_in_viewport(ratio=1)
        expect(widget).to_contain_text("Attack Path:")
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
        self.page.keyboard.press("Control+w")
        save_dialog = self.page.locator(".monaco-dialog-box:visible")
        try:
            save_dialog.wait_for(state="visible", timeout=2000)
            save_dialog.get_by_role("button", name="Don't Save").click()
            expect(save_dialog).to_be_hidden(timeout=5000)
        except Exception:
            pass

    def test_triage_local_gpu(self):
        health = self.health
        is_proxy = self.is_studio_proxy
        expected_action_prefix = "SolGuard: Server GPU AI Triage [SOL-003]" if is_proxy else "SolGuard: Local GPU AI Triage [SOL-003]"
        expected_scope_token = "full audited source file" if is_proxy else "nearby source lines"
        expected_confirm_label = "Send Full File to Server GPU" if is_proxy else "Send to Local GPU"
        expected_tab_title = "SolGuard Server GPU Triage — SOL-003" if is_proxy else "SolGuard Local GPU Triage — SOL-003"
        expected_heading = "SolGuard Server GPU AI Triage — SOL-003" if is_proxy else "SolGuard Local GPU AI Triage — SOL-003"

        # 1. Trigger GPU action, verify pre-send confirmation modal discloses destination + scope, then cancel -> 0 requests
        self.action(expected_action_prefix, exact=False)
        dialog = self.page.locator(".monaco-dialog-box:visible")
        expect(dialog).to_be_visible(timeout=15000)
        expect(dialog).to_be_in_viewport(ratio=1)
        dialog_text = dialog.inner_text()
        self.assertIn(self.endpoint if is_proxy else f"{self.endpoint.rstrip('/')}/triage", dialog_text)
        self.assertIn(expected_scope_token, dialog_text)
        expect(dialog.get_by_role("button", name="Cancel")).to_be_visible()
        expect(dialog.get_by_role("button", name=expected_confirm_label)).to_be_visible()
        confirm_shots = self.capture("gpu-confirm")
        dialog.get_by_role("button", name="Cancel").click()
        expect(dialog).to_be_hidden(timeout=10000)
        if health.get("ready") is True:
            self.assertEqual(len(self.exchanges), 0, "Cancelling pre-send modal must transmit zero requests")

        # 2. Re-trigger GPU action and confirm pre-send disclosure
        self.action(expected_action_prefix, exact=False)
        expect(dialog).to_be_visible(timeout=15000)
        dialog.get_by_role("button", name=expected_confirm_label).click()

        warning = self.page.locator(".notification-toast").filter(has_text="GPU Triage unavailable")
        triage_tab = self.page.locator(".tab").filter(has_text=expected_tab_title)
        expect(warning.or_(triage_tab)).to_be_visible(timeout=55000)
        if warning.is_visible():
            expect(warning).to_contain_text("Deterministic diagnostics remain active.")
            self.assertNotIn("ECONNREFUSED", warning.inner_text())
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
        active_tab = self.page.locator(".tab.active")
        expect(active_tab).to_contain_text(expected_tab_title)
        self.assertNotIn("Untitled-", active_tab.inner_text())
        inner = self.page.frame_locator("iframe.webview.ready").frame_locator("#active-frame")
        rust_el = inner.locator("pre.rust-code code")
        expect(rust_el).to_be_visible(timeout=15000)
        text = inner.locator("body").inner_text().replace("\xa0", " ")
        rust_text = rust_el.inner_text().replace("\xa0", " ")
        self.assertIn(expected_heading, text)
        self.assertIn("Destination", text)
        self.assertIn("Data Sent", text)
        if is_proxy:
            self.assertIn("Full audited file", text)
            self.assertNotIn("Local GPU", text)
            self.assertNotIn("local RTX 3060", text)
        self.assertEqual(len(self.exchanges), 1, "Expected one VSIX inference request")
        result = check_triage(self.exchanges[0], text, rust_text)
        result["destination_disclosed"] = True
        result["data_scope"] = "full_file" if is_proxy else "nearby_lines"
        overflow = inner.locator("pre.rust-code").evaluate(
            "pre => ({ pre: pre.scrollWidth - pre.clientWidth, doc: document.documentElement.scrollWidth - document.documentElement.clientWidth })"
        )
        self.assertLessEqual(overflow["pre"], 0, f"Rust code block clipped/scrolled: {overflow}")
        self.assertLessEqual(overflow["doc"], 0, f"Webview document overflowed horizontally: {overflow}")
        gpu_shots = self.capture("gpu")
        if PROOF:
            screenshots = {**(confirm_shots or {}), **(gpu_shots or {})}
            result.update(utc=datetime.now(timezone.utc).isoformat(), status="verified", verified=True,
                          gpu_name=health["gpu"]["gpu_name"], rule_id="SOL-003", file=FILE, line=14,
                          vsix_sha256=DIGEST, screenshots=screenshots)
            with (Path(PROOF) / "vscode-gpu.json").open("x") as output:
                json.dump(result, output, indent=2)
                output.write("\n")

    def test_z_unsaved_edit_disables_stale_quick_fix(self):
        """Editing an open file without saving disables stale Quick Fixes and offers Re-audit."""
        page = self.page
        page.locator(".tab").filter(has_text=FILE).click()
        self.line.get_by_text("vault", exact=True).first.click()
        page.keyboard.press("End")
        page.keyboard.type(" /* unsaved */")
        try:
            expect(self.line).to_contain_text("/* unsaved */", timeout=10000)
            page.keyboard.press("Control+.")
            menu = page.locator(".context-view .monaco-list:visible")
            expect(menu).to_be_visible(timeout=15000)
            expect(menu).to_be_in_viewport(ratio=1)
            menu_text = menu.inner_text()
            self.assertIn("Re-audit Active Anchor File", menu_text)
            self.assertNotIn("SolGuard Quick Fix [SOL-003]: Replace", menu_text)
            unsaved_shots = self.capture("quick-fix-unsaved")
            if PROOF:
                payload = {
                    "utc": datetime.now(timezone.utc).isoformat(),
                    "rule_id": "SOL-003",
                    "file": FILE,
                    "line": 14,
                    "status": "verified",
                    "stale_quick_fix_disabled": True,
                    "reaudit_offered": True,
                    "vsix_sha256": DIGEST,
                    "screenshots": unsaved_shots or {},
                }
                with (Path(PROOF) / "vscode-unsaved-edit.json").open("x") as output:
                    json.dump(payload, output, indent=2)
                    output.write("\n")
            page.keyboard.press("Escape")
        finally:
            page.keyboard.press("Escape")
            # Revert the unsaved edit cleanly so vulnerable_vault.rs has zero dirty state for subsequent tests.
            page.keyboard.press("F1")
            quick = page.locator(".quick-input-widget:visible")
            expect(quick).to_be_visible(timeout=10000)
            quick.locator("input.input").fill(">File: Revert File")
            cmd = quick.locator(".quick-input-list .monaco-list-row").filter(has_text="File: Revert File").first
            expect(cmd).to_be_visible(timeout=10000)
            cmd.click()
            expect(self.line).not_to_contain_text("/* unsaved */", timeout=10000)
            expect(page.locator(".tab.dirty").filter(has_text=FILE)).to_have_count(0, timeout=10000)

    def _ensure_problems_panel_open(self):
        page = self.page
        markers = page.locator(".markers-panel:visible")
        if markers.count() == 0:
            page.keyboard.press("Control+Shift+m")
            expect(markers).to_be_visible(timeout=15000)
        return markers

    def _open_workspace_file(self, filename: str):
        page = self.page
        page.keyboard.press("Control+p")
        quick = page.locator(".quick-input-widget:visible")
        expect(quick).to_be_visible(timeout=10000)
        quick.locator("input.input").fill(filename)
        option = quick.locator(".quick-input-list .monaco-list-row").filter(has_text=filename).first
        expect(option).to_be_visible(timeout=10000)
        option.click()
        expect(page.locator(".tab.active")).to_contain_text(filename, timeout=15000)

    def _collapse_file_in_problems(self, markers, filename: str):
        header = markers.locator('.monaco-list-row[aria-level="1"][aria-expanded="true"]').filter(
            has_text=filename
        )
        if header.count() > 0:
            header.first.click()

    def test_z_z1_file_review_shows_problems_and_never_clean(self):
        """Opening a Rust file with unconfirmed scope forces SolGuard: Review + Problems [REVIEW]."""
        page = self.page
        review_path = self.workspace / REVIEW_FILE
        review_path.write_text(REVIEW_SOURCE, encoding="utf-8")
        # Clear any lingering notifications from prior tests so the file-review capture stays focused.
        for btn in page.locator(".notification-toast:visible .codicon-notifications-clear").all():
            try:
                btn.click(timeout=1000)
            except Exception:
                pass
        self._open_workspace_file(REVIEW_FILE)
        expect(self.status).to_contain_text("SolGuard: Review", timeout=30000)
        expect(self.status).to_be_in_viewport(ratio=1)
        status_text = self.status.inner_text().strip()
        self.assertNotIn("Clean", status_text)
        self.assertNotIn("100/100", status_text)

        markers = self._ensure_problems_panel_open()
        self._collapse_file_in_problems(markers, FILE)
        review_row = markers.locator(".monaco-list-row").filter(has_text="[REVIEW]").first
        expect(review_row).to_be_visible(timeout=15000)
        expect(review_row).to_be_in_viewport(ratio=1)
        markers_text = markers.inner_text()
        self.assertIn("[REVIEW]", markers_text)
        self.assertIn(REVIEW_FILE, markers_text)
        diag_text = review_row.inner_text().replace("\xa0", " ").strip()
        self.assertTrue("SOL-REVIEW" in diag_text or "SOL-PARSE" in diag_text, diag_text)

        review_shots = self.capture("file-review")
        if PROOF:
            payload = {
                "utc": datetime.now(timezone.utc).isoformat(),
                "file": REVIEW_FILE,
                "status": "verified",
                "status_bar_text": status_text,
                "diagnostic_text": diag_text,
                "problems_warning_visible": True,
                "clean_or_100_absent": True,
                "vsix_sha256": DIGEST,
                "screenshots": review_shots or {},
            }
            with (Path(PROOF) / "vscode-file-review.json").open("x", encoding="utf-8") as output:
                json.dump(payload, output, indent=2)
                output.write("\n")

    def test_z_z2_workspace_review_shows_notification_and_problems(self):
        """Running Audit Workspace Programs with an incomplete Rust file shows Workspace REVIEW toast + Problems."""
        page = self.page
        review_path = self.workspace / REVIEW_FILE
        if not review_path.exists():
            review_path.write_text(REVIEW_SOURCE, encoding="utf-8")
        markers = self._ensure_problems_panel_open()
        self._collapse_file_in_problems(markers, FILE)

        page.keyboard.press("F1")
        quick = page.locator(".quick-input-widget:visible")
        expect(quick).to_be_visible(timeout=10000)
        quick.locator("input.input").fill(">SolGuard: Audit Workspace Programs")
        cmd = quick.locator(".quick-input-list .monaco-list-row").filter(
            has_text="SolGuard: Audit Workspace Programs"
        ).first
        expect(cmd).to_be_visible(timeout=10000)
        cmd.click()

        expect(self.status).to_contain_text("SolGuard Workspace: Review", timeout=30000)
        expect(self.status).to_be_in_viewport(ratio=1)
        status_text = self.status.inner_text().strip()
        self.assertNotIn("Clean", status_text)
        self.assertNotIn("100/100", status_text)

        toast = page.locator(".notification-toast").filter(has_text="SolGuard Workspace REVIEW").first
        expect(toast).to_be_visible(timeout=30000)
        message = toast.locator(".notification-list-item-message")
        if message.evaluate("el => el.scrollWidth > el.clientWidth || el.scrollHeight > el.clientHeight"):
            toast.hover()
            expand_btn = toast.get_by_role("button", name="Expand Notification")
            if expand_btn.count() > 0:
                expand_btn.first.click()
        expect(message).to_be_in_viewport(ratio=1)
        self.assertTrue(
            message.evaluate("el => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight"),
            f"Workspace REVIEW notification text clipped: {message.inner_text()!r}",
        )
        toast_text = message.inner_text().replace("\xa0", " ").strip()
        self.assertIn("SolGuard Workspace REVIEW", toast_text)
        self.assertNotIn("100/100", toast_text)

        self._collapse_file_in_problems(markers, FILE)
        review_row = markers.locator(".monaco-list-row").filter(has_text="[REVIEW]").first
        expect(review_row).to_be_visible(timeout=15000)
        expect(review_row).to_be_in_viewport(ratio=1)

        ws_shots = self.capture("workspace-review")
        if PROOF:
            payload = {
                "utc": datetime.now(timezone.utc).isoformat(),
                "file": REVIEW_FILE,
                "status": "verified",
                "status_bar_text": status_text,
                "notification_visible": True,
                "notification_text": toast_text,
                "problems_warning_visible": True,
                "clean_or_100_absent": True,
                "vsix_sha256": DIGEST,
                "screenshots": ws_shots or {},
            }
            with (Path(PROOF) / "vscode-workspace-review.json").open("x", encoding="utf-8") as output:
                json.dump(payload, output, indent=2)
                output.write("\n")
