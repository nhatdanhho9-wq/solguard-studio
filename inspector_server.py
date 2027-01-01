#!/usr/bin/env python3
"""Serve only the read-only inspector, independently of the Studio development server."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from rpc_inspector import PRESETS, inspect_solana_address

PITCH_PATH = Path(__file__).resolve().parent / "demo_submission" / "DEMO_DAY_DECK.html"


def standalone_html(path):
    # This read-only server has no Studio or extension download endpoint.
    return (path.read_bytes()
            .replace(b'href="/"', b'href="https://solguard.dtmino.com/"')
            .replace(b'href="/downloads/', b'href="https://solguard.dtmino.com/downloads/'))


class Handler(BaseHTTPRequestHandler):
    def _send(self, data, code=200):
        html = isinstance(data, bytes)
        body = data if html else json.dumps(data, allow_nan=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
        if self.command != "HEAD":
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
        if path in ("/", "/inspector", "/inspector.html"):
            self._send(standalone_html(Path(__file__).with_name("inspector.html")))
        elif path == "/pitch" and PITCH_PATH.is_file():
            self._send(standalone_html(PITCH_PATH))
        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        elif path == "/api/samples":
            self._send({"presets": PRESETS})
        elif path == "/api/health":
            self._send({"ok": True, "service": "solguard-inspector", "mode": "read-only"})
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
