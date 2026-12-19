#!/usr/bin/env python3
"""Local development server (stdlib http.server).

Usage: python3 server.py [port]   # default 8787
Serves the same routes as the Vercel deployment: /v1/*, /health,
/miner.yaml and / (index.html).
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verity import handle_request  # noqa: E402

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = {"/miner.yaml": ("miner.yaml", "text/yaml; charset=utf-8"),
          "/": ("index.html", "text/html; charset=utf-8")}


class Handler(BaseHTTPRequestHandler):
    def _params(self):
        qs = parse_qs(urlparse(self.path).query)
        return {k: v[0] for k, v in qs.items()}

    def _send(self, status, payload: bytes, content_type, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in STATIC:
            filename, ctype = STATIC[path]
            try:
                with open(os.path.join(ROOT, filename), "rb") as f:
                    return self._send(200, f.read(), ctype)
            except OSError:
                return self._send(404, b'{"error":"not found"}',
                                  "application/json")
        status, body, headers = handle_request(path, self._params())
        self._send(status, json.dumps(body).encode(), "application/json", headers)

    def do_POST(self):
        path = urlparse(self.path).path
        params = self._params()
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            if raw:
                body = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(body, dict):
                    params.update(body)
        except Exception:
            pass
        status, body, headers = handle_request(path, params)
        self._send(status, json.dumps(body).encode(), "application/json", headers)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8787
    print(f"TrapTest Verity miner on http://127.0.0.1:{port}  (Ctrl-C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
