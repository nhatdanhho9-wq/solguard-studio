"""Self-serve presentation checks. Set SOLGUARD_PITCH_PROOF to capture PNGs."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright
from inspector_server import Handler
import rpc_inspector as rpc
from server import SolGuardHandler
from test_ui_playwright import _launch_chromium

ROOT = Path(__file__).resolve().parent
DECK = ROOT / "demo_submission/DEMO_DAY_DECK.html"
PYUSD_FIXTURE = ROOT / "demo_submission/inspector-pyusd.json"
JUPITER_FIXTURE = ROOT / "demo_submission/inspector-jupiter-v6.json"
SLIDES = ("overview", "problem", "benchmark", "protocols", "dx", "market", "founder")
SOURCE = "https://blog.colosseum.com/announcing-the-winners-of-the-solana-cypherpunk-hackathon/"
# Retired error-screen PNG digests from #B1 ("Solana RPC unavailable. Try again.").
RETIRED_INSPECTOR_ERROR_SHA256 = frozenset({
    "8cbafbb7f5ccd2a0da7f013ecfbf3c993cfb407ae51d222dc05cc1aa456d493e",
    "8fd26177b0322e3e7932ead545545379a94be5d645953cdebef2134646be2100",
    "4a4aec9c2cdf48b837e5f1739c1d1d2be5f02067bcc243689ee1266c2bc3df8f",
    "a3c973bd3a1407c07d6ca19cb556414b822a33781f427c4d646b7590b2231e20",
})


def _base58_decode_32(address: str) -> bytes:
    value = 0
    for char in address:
        value = value * 58 + rpc.BASE58.index(char)
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big") if value else b""
    leading = len(address) - len(address.lstrip("1"))
    decoded = b"\x00" * leading + raw
    if len(decoded) != 32:
        raise ValueError(f"Expected 32-byte pubkey for {address!r}, got {len(decoded)}")
    return decoded


def _build_local_rpc_accounts() -> tuple[dict[str, dict], dict[str, dict]]:
    """Build Solana getAccountInfo payloads directly from recorded mainnet snapshots."""
    pyusd = json.loads(PYUSD_FIXTURE.read_text(encoding="utf-8"))
    jup = json.loads(JUPITER_FIXTURE.read_text(encoding="utf-8"))

    ext_entries = []
    for ext_name in pyusd["extensions"]:
        state = {
            role["field"]: role["address"]
            for role in pyusd["authorities"]
            if role["group"] == ext_name
        }
        ext_entries.append({"extension": ext_name, "state": state})

    pyusd_info = {
        "decimals": pyusd["decimals"],
        "supply": pyusd["supply_raw"],
        "mintAuthority": pyusd["mint_authority"],
        "freezeAuthority": pyusd["freeze_authority"],
        "extensions": ext_entries,
    }
    pyusd_account = {
        "slot": pyusd["slot"],
        "value": {
            "owner": pyusd["owner"],
            "executable": False,
            "lamports": int(pyusd["lamports_raw"]),
            "data": {"parsed": {"type": "mint", "info": pyusd_info}},
        },
    }

    jup_account = {
        "slot": jup["slot"],
        "value": {
            "owner": jup["owner"],
            "executable": True,
            "lamports": int(jup["lamports_raw"]),
            "data": {"parsed": {"type": "program", "info": {"programData": jup["program_data"]}}},
        },
    }

    has_authority = 1 if jup.get("upgrade_authority") else 0
    authority_bytes = _base58_decode_32(jup["upgrade_authority"]) if has_authority else bytes(32)
    program_header = (
        (3).to_bytes(4, "little")
        + int(jup["deployment_slot"]).to_bytes(8, "little")
        + bytes([has_authority])
        + authority_bytes
    )
    jup_program_data = {
        "slot": jup["program_data_slot"],
        "min_slot": jup["slot"],
        "value": {
            "owner": jup["owner"],
            "executable": False,
            "lamports": 0,
            "data": [base64.b64encode(program_header).decode("ascii"), "base64"],
        },
    }

    accounts = {
        pyusd["address"]: pyusd_account,
        jup["address"]: jup_account,
        jup["program_data"]: jup_program_data,
    }
    snapshots = {"pyusd": pyusd, "jupiter": jup}
    return accounts, snapshots


def _start_local_rpc_server():
    """Start an offline loopback Solana JSON-RPC fixture server on an ephemeral port."""
    accounts, snapshots = _build_local_rpc_accounts()
    state = {"force_http_503": False, "requests": []}

    class LocalSolanaRpcHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _reply(self, payload: dict, status: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length))
            req_id = req.get("id", 1)
            method = req.get("method")
            params = req.get("params") or []
            state["requests"].append({"method": method, "params": params})
            if state["force_http_503"]:
                return self._reply({"error": "upstream unavailable"}, status=503)
            if method != "getAccountInfo" or not params:
                return self._reply({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
            address = params[0]
            cfg = params[1] if len(params) > 1 and isinstance(params[1], dict) else {}
            entry = accounts.get(address)
            if entry is None:
                return self._reply({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"context": {"slot": snapshots["pyusd"]["slot"]}, "value": None},
                })
            if "min_slot" in entry:
                if cfg.get("encoding") != "base64" or cfg.get("dataSlice") != {"offset": 0, "length": rpc.PROGRAM_DATA_HEADER}:
                    return self._reply({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Expected base64 45-byte dataSlice"}})
            return self._reply({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"context": {"slot": entry["slot"]}, "value": entry["value"]},
            })

    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalSolanaRpcHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, state, snapshots


def source_hashes():
    return {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in (
            "index.html",
            "inspector.html",
            "demo_submission/inspector-pyusd.json",
            "demo_submission/inspector-jupiter-v6.json",
        )
    }


def _check_text_bounds(page, selector: str) -> list[str]:
    items = page.locator(selector)
    if items.count() == 0:
        return [f"missing selector: {selector}"]
    return items.evaluate_all("""nodes => nodes.filter(el => {
        const range = document.createRange();
        range.selectNodeContents(el);
        const rects = Array.from(range.getClientRects()).filter(r => r.width);
        if (!rects.length) return true;
        for (let box = el; box; box = box.parentElement) {
            if (box !== el && getComputedStyle(box).overflowX === 'visible') continue;
            const bounds = box.getBoundingClientRect();
            if (rects.some(r => r.left < bounds.left - 1 || r.right > bounds.right + 1)) return true;
        }
        return el.scrollWidth > el.clientWidth + 1;
    }).map(el => el.innerText.slice(0, 80))""")


class TestPitch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rpc_server, cls.rpc_thread, cls.rpc_state, cls.rpc_snapshots = _start_local_rpc_server()
        cls.addClassCleanup(cls.rpc_thread.join, 3)
        cls.addClassCleanup(cls.rpc_server.server_close)
        cls.addClassCleanup(cls.rpc_server.shutdown)
        orig_mainnet = rpc.RPC_ENDPOINTS["mainnet"]
        rpc.RPC_ENDPOINTS["mainnet"] = f"http://127.0.0.1:{cls.rpc_server.server_port}"
        cls.addClassCleanup(rpc.RPC_ENDPOINTS.__setitem__, "mainnet", orig_mainnet)

        cls.ports = []
        for handler in (Handler, SolGuardHandler):
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            cls.ports.append(server.server_port)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cls.addClassCleanup(thread.join, 3)
            cls.addClassCleanup(server.server_close)
            cls.addClassCleanup(server.shutdown)

    def test_local_rpc_fixture_matches_recorded_snapshots(self):
        """Local loopback JSON-RPC replay must reproduce PYUSD and Jupiter v6 snapshots field-for-field."""
        for key in ("pyusd", "jupiter"):
            expected = dict(self.rpc_snapshots[key])
            actual = rpc.inspect_solana_address(expected["address"], "mainnet")
            self.assertTrue(actual.get("ok"), actual)
            expected.pop("latency_ms", None)
            actual.pop("latency_ms", None)
            self.assertEqual(actual, expected, f"Local RPC fixture mismatch for {key}")

    def test_pitch_http(self):
        for port in self.ports:
            for path in ("/pitch", "/pitch?slide=6", "/pitch/missing"):
                for method in ("GET", "HEAD"):
                    with self.subTest(port=port, path=path, method=method):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn.request(method, path)
                            response = conn.getresponse()
                            content = response.read()
                            self.assertEqual(response.status, 404 if path.endswith("missing") else 200)
                            if response.status == 200:
                                self.assertEqual(response.getheader("Content-Type"), "text/html; charset=utf-8")
                                if port == self.ports[1] or method == "HEAD":
                                    self.assertEqual(content, DECK.read_bytes() if method == "GET" else b"")
                                else:
                                    self.assertIn(b'id="deckStudioLink" href="https://solguard.dtmino.com/"', content)
                                    self.assertEqual(content.count(b'href="/downloads/solguard-vscode-2.0.0.vsix"'), 2)
                                    self.assertNotIn(b'href="/"', content)
                        finally:
                            conn.close()

    def test_market_citation(self):
        slide = DECK.read_text().split('data-title="Market & GTM">', 1)[1].split("</section>")[0]
        for fact in (SOURCE, "1,576", "9,000", "2025", "5–10"):
            self.assertIn(fact, slide)

    def test_rendered_gallery(self):
        head = (ROOT / "README.md").read_text().split("## Install-Free Quickstart")[0]
        self.assertIn("](demo_submission/PITCH.md)", head)
        gallery = (ROOT / "demo_submission/PITCH.md").read_text()
        for heading, sizes in (("Desktop", ["1440x900"]), ("Mobile", ["390x844"]),
                               ("All slides", ["1440x900", "390x844"])):
            with self.subTest(gallery=heading):
                anchor = heading.lower().replace(" ", "-")
                self.assertIn(f"[{heading}](#{anchor})", gallery)
                self.assertEqual(gallery.count(f"## {heading}\n"), 1)
                section = gallery.split(f"## {heading}\n")[1].split("\n## ", 1)[0]
                images = re.findall(
                    r"^!\[[^\]]*\]\(\.\./evidence/pitch-([\w-]+)\.png\)$",
                    section, re.MULTILINE,
                )
                slides = ("all",) if heading == "All slides" else SLIDES
                self.assertEqual(images, [f"{name}-{size}" for size in sizes for name in slides])
        proof = Path(os.environ.get("SOLGUARD_PITCH_PROOF", ROOT / "evidence"))
        report = json.loads((proof / "viewport-report.json").read_text())
        self.assertEqual(report["deck_sha256"], hashlib.sha256(DECK.read_bytes()).hexdigest(),
                         "Deck changed. Refresh with SOLGUARD_PITCH_PROOF=evidence python3 -m unittest test_solguard_pitch")
        self.assertCountEqual(
            [row["file"] for row in report["captures"]],
            [f"{name}-{size}.png" for size in ("1440x900", "390x844")
             for name in ("home", "gpu-offline-help", "inspector", "standalone-inspector",
                          *(f"pitch-{slide}" for slide in (*SLIDES, "all")))],
        )
        self.assertEqual(report["source_sha256"], source_hashes(),
                         "Refresh Studio and Inspector screenshots with SOLGUARD_PITCH_PROOF=evidence.")
        seen_hashes = {}
        expected_inspector = {
            "inspector": {
                "title": "PYUSD · Token-2022 Mint",
                "account": self.rpc_snapshots["pyusd"]["address"],
                "slot": self.rpc_snapshots["pyusd"]["slot"],
                "authorities_count": len(self.rpc_snapshots["pyusd"]["authorities"]),
                "addresses": [
                    self.rpc_snapshots["pyusd"]["mint_authority"],
                    self.rpc_snapshots["pyusd"]["freeze_authority"],
                ],
                "fixture": "demo_submission/inspector-pyusd.json",
            },
            "standalone-inspector": {
                "title": "Jupiter v6 · Executable Solana Program",
                "account": self.rpc_snapshots["jupiter"]["address"],
                "slot": self.rpc_snapshots["jupiter"]["slot"],
                "authorities_count": len(self.rpc_snapshots["jupiter"]["authorities"]),
                "addresses": [self.rpc_snapshots["jupiter"]["upgrade_authority"]],
                "program_data": self.rpc_snapshots["jupiter"]["program_data"],
                "fixture": "demo_submission/inspector-jupiter-v6.json",
            },
        }
        for row in report["captures"]:
            self.assertEqual(row["internal_px"], 0)
            self.assertEqual(row["clipped"], [])
            self.assertTrue(row["javascript"])
            self.assertFalse(row["errors"])
            self.assertEqual(row["overflow_px"], 0)
            raw = (proof / row["file"]).read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n") and raw.endswith(b"IEND\xaeB`\x82"), row["file"])
            digest = hashlib.sha256(raw).hexdigest()
            self.assertEqual(row["sha256"], digest)
            self.assertNotIn(
                digest,
                RETIRED_INSPECTOR_ERROR_SHA256,
                f"Retired RPC error-screen PNG cannot be published: {row['file']}",
            )
            self.assertNotIn(digest, seen_hashes, f"Duplicate PNG bytes: {row['file']} == {seen_hashes.get(digest)}")
            seen_hashes[digest] = row["file"]
            if row["state"] in expected_inspector:
                exp = expected_inspector[row["state"]]
                self.assertIs(row.get("authority_map_loaded"), True, row["file"])
                self.assertIs(row.get("report_visible"), True, row["file"])
                self.assertEqual(row.get("error_message"), "", row["file"])
                for key, val in exp.items():
                    self.assertEqual(row.get(key), val, f"{row['file']} field {key!r}")
        for size in ("1440x900", "390x844"):
            for name in (*SLIDES, "all"):
                filename = f"pitch-{name}-{size}.png"
                with self.subTest(filename=filename):
                    data = (proof / filename).read_bytes()
                    self.assertTrue(data.startswith(b"\x89PNG"))
                    entry = next(row for row in report["captures"] if row["file"] == filename)
                    self.assertEqual(entry["sha256"], hashlib.sha256(data).hexdigest())

    def capture(self, page, name, full=False, extra=None):
        metrics = page.evaluate("""() => {
          const root = document.documentElement;
          const bars = [...document.querySelectorAll(
            '.header-badges, .workbench-nav, .top-actions, .nav')];
          const clipped = [];
          for (const bar of bars) {
            const r = bar.getBoundingClientRect();
            for (const el of bar.children) {
              const b = el.getBoundingClientRect();
              if (!b.width) continue;
              if (b.left < Math.max(0, r.left) - .5 ||
                  b.right > Math.min(innerWidth, r.right) + .5 ||
                  el.scrollWidth > el.clientWidth + 1)
                clipped.push(el.id || el.className);
            }
          }
          return {overflow_px: root.scrollWidth - root.clientWidth,
            internal_px: Math.max(0, ...[...bars, ...document.querySelectorAll('.slide, .table-wrap')]
              .map(b => b.scrollWidth - b.clientWidth)), clipped};
        }""")
        self.assertEqual(metrics, dict(overflow_px=0, internal_px=0, clipped=[]), name)
        filename = f"{name}-{self.size}.png"
        if self.output:
            # In a full document capture, pin the sticky footer to the document end.
            # No content or control is hidden. Live geometry is checked above.
            style = ".nav { position: static !important; }" if full and name.startswith("pitch-") and (
                self.size == "390x844" or name == "pitch-all") else None
            png = page.screenshot(path=Path(self.output) / filename, full_page=full,
                                  style=style, animations="disabled")
            if name == "pitch-all":
                (Path(self.output) / f"pitch-all-slides-{self.size}.png").write_bytes(png)
            if name.startswith("pitch-") and name[6:] in SLIDES:
                alias = Path(self.output) / f"pitch-slide-{SLIDES.index(name[6:]) + 1}-{self.size}.png"
                if alias.exists():
                    alias.write_bytes(png)
            if name == "pitch-overview":
                (Path(self.output) / f"pitch-{self.size}.png").write_bytes(png)
        self.assertEqual(self.errors, [])
        record = dict(file=filename, state=name, viewport=self.size,
                      sha256=hashlib.sha256(png).hexdigest() if self.output else None,
                      route=page.url[len(self.base):],
                      server=self.server, javascript=True,
                      errors=list(self.errors), **metrics)
        if extra:
            record.update(extra)
        self.records.append(record)

    def capture_gpu_offline_help(self, browser, width, height):
        offline_page = browser.new_page(viewport=dict(width=width, height=height))
        offline_page.set_default_timeout(20000)
        saved_errors = self.errors
        self.errors = []
        offline_page.on("pageerror", lambda e: self.errors.append(str(e)))
        offline_page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
        try:
            def force_offline(route):
                upstream = route.fetch()
                payload = upstream.json()
                payload["gpu_triage"] = {"ready": False, "status": "offline"}
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(payload),
                )

            offline_page.route("**/api/health", force_offline)
            response = offline_page.goto(self.base + "/", wait_until="networkidle")
            self.assertEqual(response.status, 200)
            offline_page.wait_for_selector("#findingsList .finding")
            offline_page.wait_for_selector("#accountGraphCards .graph-field")
            self.assertIn("Offline", offline_page.inner_text("#gpuStatusPill"))
            self.assertEqual(offline_page.locator('#findingsList [id^="gpubtn_"]:visible').count(), 1)
            self.assertTrue(offline_page.locator('#findingsList [id^="gpubtn_"]:visible').first.is_disabled())
            self.assertEqual(offline_page.locator("#findingsList .gpu-disclosure:visible").count(), 0)
            help_btn = offline_page.locator("#findingsList .gpu-help:visible")
            self.assertEqual(help_btn.count(), 1)
            help_btn.first.click()
            self.assertEqual(help_btn.first.get_attribute("aria-expanded"), "true")
            self.assertTrue(offline_page.locator("#offline_aud_0").is_visible())
            offline_text = offline_page.inner_text("#offline_aud_0")
            self.assertIn("offline", offline_text.lower())
            self.assertIn("No code was sent", offline_text)
            self.assertIn("Static findings remain available", offline_text)
            offline_page.evaluate("scrollTo({top:0, left:0, behavior:'instant'})")
            self.capture(offline_page, "gpu-offline-help", full=True)
        finally:
            self.errors = saved_errors
            offline_page.close()

    def test_layout(self):
        self.output = os.environ.get("SOLGUARD_PITCH_PROOF")
        sources = source_hashes()
        self.records = []
        with sync_playwright() as pw:
            browser = _launch_chromium(pw)
            for width, height in ((1440, 900), (390, 844)):
                self.size = f"{width}x{height}"
                for index, path in ((1, "/"), (1, "/inspector"), (0, "/inspector")):
                    self.server = ("standalone", "studio")[index]
                    with self.subTest(size=self.size, server=self.server, route=path):
                        self.base = f"http://127.0.0.1:{self.ports[index]}"
                        page = browser.new_page(viewport=dict(width=width, height=height))
                        page.set_default_timeout(20000)
                        page.context.grant_permissions(["clipboard-read", "clipboard-write"])
                        self.errors = []
                        page.on("pageerror", lambda e: self.errors.append(str(e)))
                        page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" else None)
                        try:
                            response = page.goto(self.base + path, wait_until="networkidle")
                            self.assertEqual(response.status, 200)
                            extra = None
                            if path == "/":
                                page.wait_for_selector("#findingsList .finding")
                                page.wait_for_selector("#accountGraphCards .graph-field")
                                self.assertTrue(page.input_value("#code").strip())
                                self.assertTrue(page.inner_text("#scoreNum").strip().isdigit())
                                self.assertNotIn("checking", page.inner_text("#gpuStatusPill"))
                                self.assertNotIn("`", page.inner_text("#findingsList"))
                                self.assertEqual(page.locator("#code, .graph-field > span:first-child")
                                                 .evaluate_all("xs => xs.filter(x=>x.scrollWidth>x.clientWidth+1).length"), 0)
                                if "Offline" in page.inner_text("#gpuStatusPill"):
                                    self.assertTrue(page.locator('[id^="gpubtn_"]').first.is_disabled())
                            else:
                                self.assertEqual(page.get_attribute("#studioLink", "href"),
                                                 "/" if index else "https://solguard.dtmino.com/")
                                preset = "PYUSD" if index else "Jupiter v6"
                                snap = self.rpc_snapshots["pyusd" if index else "jupiter"]
                                button = page.get_by_role("button", name=preset, exact=True)
                                button.wait_for(state="visible")
                                if not index:
                                    # Wait for initial auto-load to finish, then click Jupiter v6 on standalone.
                                    page.wait_for_selector("#report:not([hidden])")
                                    with page.expect_response("**/api/inspect-rpc") as rpc_resp:
                                        button.click()
                                    self.assertEqual(rpc_resp.value.status, 200)
                                    self.assertTrue(rpc_resp.value.json().get("ok"))
                                expected_title = (
                                    "PYUSD · Token-2022 Mint"
                                    if index else "Jupiter v6 · Executable Solana Program"
                                )
                                page.wait_for_function(
                                    """expected => {
                                        const report = document.querySelector('#report');
                                        const title = document.querySelector('#title');
                                        return report && !report.hidden && title && title.innerText.trim() === expected;
                                    }""",
                                    arg=expected_title,
                                )
                                self.assertEqual(page.input_value("#rpcAddr"), snap["address"])
                                self.assertEqual(page.get_attribute("#message", "data-error"), "false")
                                self.assertEqual(page.inner_text("#message").strip(), "")
                                self.assertEqual(page.inner_text("#account").strip(), snap["address"])
                                self.assertIn(f"Finalized slot {snap['slot']:,}", page.inner_text("#timing"))
                                rendered_addresses = [a.strip() for a in page.locator(".node a").all_text_contents()]
                                if index:
                                    expected_addrs = [snap["mint_authority"], snap["freeze_authority"]]
                                    self.assertEqual(rendered_addresses, expected_addrs)
                                    self.assertEqual(page.locator("#extensions button").count(), len(snap["extensions"]))
                                    self.assertIn("12 fields · 2 addresses · 1 unset", page.inner_text("#counts"))
                                    facts_text = page.inner_text("#facts")
                                    self.assertIn(snap["supply_formatted"], facts_text)
                                    self.assertIn(snap["owner"], facts_text)
                                    extra = {
                                        "authority_map_loaded": True,
                                        "report_visible": True,
                                        "error_message": "",
                                        "title": expected_title,
                                        "account": snap["address"],
                                        "slot": snap["slot"],
                                        "authorities_count": len(snap["authorities"]),
                                        "addresses": rendered_addresses,
                                        "fixture": "demo_submission/inspector-pyusd.json",
                                    }
                                else:
                                    expected_addrs = [snap["upgrade_authority"]]
                                    self.assertEqual(rendered_addresses, expected_addrs)
                                    self.assertEqual(page.inner_text("#counts").strip(), "1 field · 1 address")
                                    facts_text = page.inner_text("#facts")
                                    self.assertIn(snap["program_data"], facts_text)
                                    self.assertIn(str(snap["program_data_slot"]), facts_text)
                                    self.assertIn("45 bytes", facts_text)
                                    self.assertIn(str(snap["deployment_slot"]), facts_text)
                                    extra = {
                                        "authority_map_loaded": True,
                                        "report_visible": True,
                                        "error_message": "",
                                        "title": expected_title,
                                        "account": snap["address"],
                                        "slot": snap["slot"],
                                        "authorities_count": len(snap["authorities"]),
                                        "addresses": rendered_addresses,
                                        "program_data": snap["program_data"],
                                        "fixture": "demo_submission/inspector-jupiter-v6.json",
                                    }
                                self.assertEqual(
                                    _check_text_bounds(page, ".node a, #account, #facts a code"),
                                    [],
                                    f"Clipped inspector text on {self.server} {self.size}",
                                )
                            self.capture(page, ("standalone-inspector" if not index else "inspector")
                                         if path != "/" else "home", full=True, extra=extra)
                            if path == "/" and index:
                                self.capture_gpu_offline_help(browser, width, height)
                            link = page.locator("#pitchDeckLink")
                            self.assertTrue(link.is_visible())
                            self.assertEqual(link.get_attribute("href"), "/pitch")
                            link.click()
                            page.wait_for_url(self.base + "/pitch")
                            self.assertEqual(self.errors, [])
                            if path == "/inspector" and index:
                                for n, name in enumerate(SLIDES, 1):
                                    self.assertEqual(page.inner_text("#counter"), f"{n} / 7")
                                    self.capture(page, "pitch-" + name, full=True)
                                    if width == 390:
                                        self.assertTrue(page.eval_on_selector(".slide.active",
                                            "s => s.scrollHeight <= s.clientHeight + 1"))
                                    if n == 7:
                                        page.click("#copyCommand")
                                        self.assertEqual(page.evaluate("navigator.clipboard.readText()"),
                                                         page.text_content(".cmd-strip"))
                                    if n < 7:
                                        page.click("#btnNext")
                                page.click("#btnToggleMode")
                                self.assertEqual(page.locator(".slide:visible").count(), 7)
                                self.capture(page, "pitch-all", full=True)
                                page.click("#btnToggleMode")
                                self.assertEqual(page.inner_text("#counter"), "7 / 7")
                            elif not index:
                                self.assertEqual(page.inner_text("#counter"), "1 / 7")
                        finally:
                            page.close()
            browser.close()
        if self.output:
            self.assertEqual(sources, source_hashes(), "Studio or Inspector changed during capture")
            report = {"deck_sha256": hashlib.sha256(DECK.read_bytes()).hexdigest(),
                      "source_sha256": sources, "captures": self.records}
            (Path(self.output) / "viewport-report.json").write_text(json.dumps(report, indent=2) + "\n")

    def test_inspector_rpc_error_recovery_and_interactions(self):
        """Adversarial offline DOM check: RPC 503 outage, account-not-found, recovery, and copy actions."""
        pyusd = self.rpc_snapshots["pyusd"]
        jup = self.rpc_snapshots["jupiter"]
        with sync_playwright() as pw:
            browser = _launch_chromium(pw)
            try:
                for index, server_label in ((1, "studio"), (0, "standalone")):
                    base = f"http://127.0.0.1:{self.ports[index]}"
                    for width, height in ((1440, 900), (390, 844)):
                        with self.subTest(server=server_label, viewport=f"{width}x{height}"):
                            page = browser.new_page(viewport=dict(width=width, height=height))
                            page.set_default_timeout(20000)
                            page.context.grant_permissions(["clipboard-read", "clipboard-write"])
                            errors = []
                            page.on("pageerror", lambda e: errors.append(str(e)))
                            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
                            try:
                                # 1. Cold load during an RPC 503 outage must show error and keep #report hidden.
                                self.rpc_state["force_http_503"] = True
                                self.assertEqual(page.goto(base + "/inspector", wait_until="networkidle").status, 200)
                                page.wait_for_selector('#message[data-error="true"]')
                                self.assertIn("503", page.inner_text("#message"))
                                self.assertFalse(page.is_visible("#report"))

                                # 2. RPC recovers: clicking Jupiter v6 clears error and loads full ProgramData map.
                                self.rpc_state["force_http_503"] = False
                                with page.expect_response("**/api/inspect-rpc") as jup_resp:
                                    page.get_by_role("button", name="Jupiter v6", exact=True).click()
                                self.assertEqual(jup_resp.value.status, 200)
                                page.wait_for_selector("#report:not([hidden])")
                                self.assertEqual(page.inner_text("#message").strip(), "")
                                self.assertEqual(page.inner_text("#title").strip(), "Jupiter v6 · Executable Solana Program")
                                self.assertEqual(page.locator(".node a").all_text_contents(), [jup["upgrade_authority"]])

                                # 3. Real DOM Copy address & Copy for PR on loaded Jupiter v6 view.
                                page.get_by_role("button", name="Copy address " + jup["upgrade_authority"], exact=True).click()
                                page.wait_for_function(
                                    "async expected => (await navigator.clipboard.readText()) === expected",
                                    arg=jup["upgrade_authority"],
                                )
                                page.click("#copy")
                                page.wait_for_function(
                                    "async () => (await navigator.clipboard.readText()).includes('Upgrade authority')"
                                )
                                md = page.evaluate("navigator.clipboard.readText()")
                                self.assertIn(jup["program_data"], md)
                                self.assertIn(str(jup["slot"]), md)
                                self.assertIn(jup["upgrade_authority"], md)

                                # 4. Clicking an unmapped preset (BONK -> value: null) hides stale #report cleanly.
                                with page.expect_response("**/api/inspect-rpc") as bonk_resp:
                                    page.get_by_role("button", name="BONK", exact=True).click()
                                self.assertEqual(bonk_resp.value.status, 200)
                                page.wait_for_selector('#message[data-error="true"]')
                                self.assertIn("Account not found", page.inner_text("#message"))
                                self.assertFalse(page.is_visible("#report"))

                                # 5. Switching back to PYUSD restores all 12 authority fields & 8 extensions.
                                with page.expect_response("**/api/inspect-rpc") as pyusd_resp:
                                    page.get_by_role("button", name="PYUSD", exact=True).click()
                                self.assertEqual(pyusd_resp.value.status, 200)
                                page.wait_for_selector("#report:not([hidden])")
                                self.assertEqual(page.inner_text("#title").strip(), "PYUSD · Token-2022 Mint")
                                self.assertEqual(page.locator("#extensions button").count(), len(pyusd["extensions"]))
                                self.assertEqual(errors, [])
                            finally:
                                self.rpc_state["force_http_503"] = False
                                page.close()
            finally:
                browser.close()

