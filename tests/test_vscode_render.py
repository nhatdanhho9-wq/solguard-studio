"""Exercise the release VSIX in a clean Linux desktop, using real Monaco controls.

xvfb-run -a -s '-screen 0 1440x900x24' python3 -m unittest discover -s tests -p test_vscode_render.py -v

Set SOLGUARD_VSCODE_CLI to the distribution's bin/code if it isn't on PATH.
SOLGUARD_VSCODE_PROOF selects an empty staging directory for the PNGs.
REQUIRE_LIVE_GPU_TRIAGE=1 requires a live verdict. Never promote an offline toast.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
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


class Release(unittest.TestCase):
    def test_pinned_vsix(self):
        check_release()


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
        (profile / "User/settings.json").write_text(json.dumps({
            "solguard.engine": "python", "solguard.gpuTriageUrl": DEFAULT_GPU_TRIAGE_URL,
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
            png = cls.page.screenshot(animations="disabled")
            with path.open("xb") as output:
                output.write(png)
            print(path, sha256(png).hexdigest(), flush=True)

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
        health = get_triage_health()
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
        self.assertRegex(text, r"Verdict:\*\* `(TRUE_POSITIVE|LIKELY_FALSE_POSITIVE|NEEDS_CONTEXT)`")
        self.assertRegex(text, r"Model:\*\* `[^`]+`")
        self.assertRegex(text, r"Latency:\*\* `[1-9]\d*(?:\.\d+)? ms`")
        self.assertRegex(text, r"## Risk Summary\n\S")
        self.assertRegex(text, r"## Recommended Anchor Rust Fix\n```rust\n\S")
        self.assertNotIn("`local-gpu`", text)
        for token in ("**Verdict:**", "**Latency:**", "## Risk Summary", "## Recommended Anchor Rust Fix"):
            line = editor.locator(".view-line").filter(has_text=token)
            self.assert_text_fits(line, ".editor-scrollable", token)
        self.capture("gpu")
