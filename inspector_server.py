#!/usr/bin/env python3
"""Serve only the read-only inspector, independently of the Studio development server."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from rpc_inspector import PRESETS, inspect_solana_address
from vsix_release import VSIX_PATH, read_vsix

ROOT = Path(__file__).resolve().parent
PITCH_PATH = ROOT / "demo_submission" / "DEMO_DAY_DECK.html"
INSPECTOR_PATH = ROOT / "inspector.html"


def standalone_html(path):
    # Only the workbench lives elsewhere. The deck and extension stay local.
    return path.read_bytes().replace(b'href="/"', b'href="https://solguard.dtmino.com/"')


class Handler(BaseHTTPRequestHandler):
    def _send(self, data, code=200, *, download=False):
        binary = isinstance(data, bytes)
        body = data if binary else json.dumps(data, allow_nan=False).encode()
        self.send_response(code)
        if download:
            self.send_header("Content-Type", "application/vsix")
            self.send_header("Content-Disposition", f'attachment; filename="{VSIX_PATH.name}"')
        else:
            self.send_header("Content-Type", "text/html; charset=utf-8" if binary else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/inspector", "/inspector.html") and INSPECTOR_PATH.is_file():
            self._send(standalone_html(INSPECTOR_PATH))
        elif path == "/pitch" and PITCH_PATH.is_file():
            self._send(standalone_html(PITCH_PATH))
        elif path == "/downloads/" + VSIX_PATH.name:
            data = read_vsix(VSIX_PATH)
            if data is not None:
                self._send(data, download=True)
            elif VSIX_PATH.is_file():
                self._send({"ok": False, "error": "vsix_incompatible"}, 503)
            else:
                self._send({"ok": False, "error": "vsix_not_built"}, 404)
        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        elif path == "/api/samples":
            self._send({"presets": PRESETS})
        elif path == "/api/health":
            available = read_vsix(VSIX_PATH) is not None
            pitch = PITCH_PATH.is_file()
            self._send({
                "ok": True, "service": "solguard-inspector", "mode": "read-only",
                "version": "2.0.1", "vsix_available": available, "pitch_available": pitch,
                "release_ready": available and pitch and INSPECTOR_PATH.is_file(),
            })
        else:
            self._send({"ok": False, "error": "Unknown path"}, 404)

    def do_POST(self):
        if urlparse(self.path).path != "/api/inspect-rpc":
            return self._send({"ok": False, "error": "Unknown path"}, 404)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 2048:
                raise ValueError
            obj = json.loads(self.rfile.read(size))
            if not isinstance(obj, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self._send({"ok": False, "error": "Expected a JSON object up to 2048 bytes."}, 400)
        self._send(inspect_solana_address(obj.get("address"), obj.get("network", "mainnet")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8080, type=int)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.host, args.port), Handler) as server:
        server.serve_forever()
