import os
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from verity import handle_request  # noqa: E402

class handler(BaseHTTPRequestHandler):
    """Single serverless function for all routes (Hobby 12-function cap).
    vercel.json rewrites /v1/<path> and /health here with ?__route=..."""
    def _respond(self, params):
        route = params.pop("__route", None) or urlparse(self.path).path
        status, body, headers = handle_request(route, params)
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(payload)
    def do_GET(self):
        qs = parse_qs(urlparse(self.path).query)
        self._respond({k: v[0] for k, v in qs.items()})
    def do_HEAD(self):
        qs = parse_qs(urlparse(self.path).query)
        params = {k: v[0] for k, v in qs.items()}
        route = params.pop("__route", None) or urlparse(self.path).path
        status, body, headers = handle_request(route, params)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
    def do_POST(self):
        qs = parse_qs(urlparse(self.path).query)
        params = {k: v[0] for k, v in qs.items()}
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            if raw:
                body = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(body, dict):
                    params.update(body)
        except Exception:
            pass
        self._respond(params)
    def log_message(self, *args):
        pass
