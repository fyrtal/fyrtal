"""Stands in for Slack and for any webhook in the scenarios: records every POST.

Each request is appended to /tmp/hooks.jsonl as one line with its path, its
X-Fyrtal-Signature header and its body, and answered 200.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with open("/tmp/hooks.jsonl", "a") as f:
            f.write(json.dumps({
                "path": self.path,
                "signature": self.headers.get("X-Fyrtal-Signature"),
                "body": body.decode("utf-8", "replace"),
            }) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 8080), Hook).serve_forever()
