#!/usr/bin/env python3
"""A stand-in for the EU's VAT number register, for try-billing.sh.

A number starting with 1 exists, one starting with 9 cannot be checked right
now (as when a member state's register is away), any other does not exist.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Register(BaseHTTPRequestHandler):
    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        number = asked.get("vatNumber", "")
        if number.startswith("9"):
            self.send_response(503)
            self.end_headers()
            return
        valid = number.startswith("1")
        body = json.dumps({"countryCode": asked.get("countryCode"), "vatNumber": number, "valid": valid,
                           "name": "ACME GMBH" if valid else "---"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", int(sys.argv[1])), Register).serve_forever()
