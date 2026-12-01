#!/usr/bin/env python3
"""A stand-in for Mollie's payment API: mollie-stub.py PORT [PUBLIC-URL].

It answers the calls Fyrtal makes (customers, payments, mandates) the way
Mollie's documentation describes them, keeps everything in memory, and plays
the customer's part too:

  GET /checkout/<payment>                  a page with "pay" and "fail" to click
  GET /checkout/<payment>?outcome=paid     the customer pays (or: failed, canceled, expired)

A charge against a stored card is settled half a second after it is asked
for, as paid unless told otherwise. For the checks:

  POST /stub/fail-next      the next charge against a card fails
  POST /stub/quiet          no more notices are sent to the webhook address
  GET  /stub/payments       every payment as it was asked for and as it is now

No money is involved and no card number is ever seen: the card is always a
Visa ending in 4242.
"""
import json
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
PUBLIC = sys.argv[2] if len(sys.argv) > 2 else f"http://localhost:{PORT}"
lock = threading.Lock()
customers, payments, mandates = {}, {}, {}
flags = {"fail_next": False, "quiet": False}
counter = [0]


def new_id(prefix):
    counter[0] += 1
    return f"{prefix}_stub{counter[0]:04d}"


def notify(payment):
    """Tells the webhook address that the payment changed: its id and nothing else."""
    url = payment["asked"].get("webhookUrl")
    if not url or flags["quiet"]:
        return
    body = urllib.parse.urlencode({"id": payment["id"]}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(url, data=body), timeout=10).read()
    except Exception as error:  # the real one would try again later
        print(f"mollie-stub: webhook {url} failed: {error}", file=sys.stderr)


def finish(payment, outcome):
    with lock:
        if payment["status"] in ("paid", "failed", "canceled", "expired"):
            return
        payment["status"] = outcome
        asked = payment["asked"]
        if outcome == "paid" and asked.get("sequenceType") == "first":
            mandate = {
                "resource": "mandate", "id": new_id("mdt"), "status": "valid", "method": "creditcard",
                "customerId": asked["customerId"],
                "details": {"cardHolder": "T. TEST", "cardNumber": "4242", "cardLabel": "Visa", "cardExpiryDate": "2029-12-31"},
            }
            mandates.setdefault(asked["customerId"], []).append(mandate)
            payment["mandateId"] = mandate["id"]
    notify(payment)


def shown(payment):
    asked = payment["asked"]
    out = {
        "resource": "payment", "id": payment["id"], "mode": "test", "status": payment["status"],
        "amount": asked["amount"], "description": asked["description"], "metadata": asked.get("metadata"),
        "sequenceType": asked.get("sequenceType", "oneoff"), "customerId": asked.get("customerId"),
        "mandateId": payment.get("mandateId") or asked.get("mandateId"),
        "method": "creditcard", "_links": {},
    }
    if payment["status"] == "paid":
        out["details"] = {"cardNumber": "4242", "cardHolder": "T. TEST", "cardLabel": "Visa"}
    if payment["status"] == "open" and asked.get("sequenceType") != "recurring":
        out["_links"]["checkout"] = {"href": f"{PUBLIC}/checkout/{payment['id']}", "type": "text/html"}
    return out


class Mollie(BaseHTTPRequestHandler):
    def answer(self, status, body=None, kind="application/hal+json", headers=()):
        data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        if data:
            self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, status, title, detail, field=None):
        body = {"status": status, "title": title, "detail": detail}
        if field:
            body["field"] = field
        self.answer(status, body)

    def api_key_ok(self):
        if self.headers.get("Authorization", "").startswith("Bearer test_"):
            return True
        self.refuse(401, "Unauthorized Request", "Missing authentication, or failed to authenticate")
        return False

    def body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0)
        return json.loads(raw) if raw else {}

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/stub/fail-next":
            flags["fail_next"] = True
            return self.answer(200, {"fail_next": True})
        if path == "/stub/quiet":
            flags["quiet"] = True
            return self.answer(200, {"quiet": True})
        if not self.api_key_ok():
            return
        asked = self.body()
        if path == "/v2/customers":
            customer = {"resource": "customer", "id": new_id("cst"), "name": asked.get("name"), "email": asked.get("email"), "metadata": asked.get("metadata")}
            customers[customer["id"]] = customer
            return self.answer(201, customer)
        if path == "/v2/payments":
            amount = asked.get("amount") or {}
            if not isinstance(amount.get("value"), str) or "." not in amount.get("value", "") or not amount.get("currency"):
                return self.refuse(422, "Unprocessable Entity", "The amount is invalid", "amount")
            if not asked.get("description"):
                return self.refuse(422, "Unprocessable Entity", "The description is missing", "description")
            kind = asked.get("sequenceType", "oneoff")
            if "localhost" in asked.get("webhookUrl", "") and PUBLIC.startswith("https://api.mollie.com"):
                return self.refuse(422, "Unprocessable Entity", "The webhook URL is invalid because it is unreachable from Mollie's point of view", "webhookUrl")
            if kind == "recurring":
                valid = [m for m in mandates.get(asked.get("customerId"), []) if m["status"] == "valid"]
                wanted = asked.get("mandateId")
                if not valid or (wanted and wanted not in [m["id"] for m in valid]):
                    return self.refuse(422, "Unprocessable Entity", "The customer has no suitable mandates", "customerId")
            elif not asked.get("redirectUrl"):
                return self.refuse(422, "Unprocessable Entity", "The redirect URL is missing", "redirectUrl")
            if kind != "oneoff" and asked.get("customerId") not in customers:
                return self.refuse(422, "Unprocessable Entity", "The customer id is invalid", "customerId")
            payment = {"id": new_id("tr"), "status": "pending" if kind == "recurring" else "open", "asked": asked}
            payments[payment["id"]] = payment
            if kind == "recurring":
                outcome = "failed" if flags["fail_next"] else "paid"
                flags["fail_next"] = False
                threading.Timer(0.5, finish, (payment, outcome)).start()
            return self.answer(201, shown(payment))
        self.refuse(404, "Not Found", "No route matches")

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        parts = [p for p in url.path.split("/") if p]
        if parts[:1] == ["checkout"] and len(parts) == 2 and parts[1] in payments:
            payment = payments[parts[1]]
            outcome = urllib.parse.parse_qs(url.query).get("outcome", [None])[0]
            if outcome in ("paid", "failed", "canceled", "expired"):
                finish(payment, outcome)
                return self.answer(302, headers=[("Location", payment["asked"].get("redirectUrl", "/"))])
            amount = payment["asked"]["amount"]
            page = f"""<!doctype html><meta charset="utf-8"><title>Stand-in for Mollie</title>
<body style="font: 16px system-ui; max-width: 30em; margin: 4em auto">
<h1>A stand-in for Mollie</h1>
<p>{payment['asked']['description']}: {amount['value']} {amount['currency']}. No money is involved; the card is a Visa ending in 4242.</p>
<p><a href="?outcome=paid">Pay</a> · <a href="?outcome=failed">Let it fail</a> · <a href="?outcome=canceled">Cancel</a></p>"""
            return self.answer(200, page.encode(), "text/html; charset=utf-8")
        if parts == ["stub", "payments"]:
            return self.answer(200, [{"id": p["id"], "status": p["status"], "asked": p["asked"]} for p in payments.values()])
        if not self.api_key_ok():
            return
        if parts[:2] == ["v2", "payments"] and len(parts) == 3:
            if parts[2] not in payments:
                return self.refuse(404, "Not Found", "No payment exists with token " + parts[2])
            return self.answer(200, shown(payments[parts[2]]))
        if parts[:2] == ["v2", "customers"] and parts[3:] == ["mandates"]:
            mine = [m for m in mandates.get(parts[2], []) if m["status"] != "revoked"]
            return self.answer(200, {"count": len(mine), "_embedded": {"mandates": mine}})
        self.refuse(404, "Not Found", "No route matches")

    def do_DELETE(self):
        if not self.api_key_ok():
            return
        parts = [p for p in self.path.split("/") if p]
        if parts[:2] == ["v2", "customers"] and len(parts) == 5 and parts[3] == "mandates":
            for mandate in mandates.get(parts[2], []):
                if mandate["id"] == parts[4] and mandate["status"] != "revoked":
                    mandate["status"] = "revoked"
                    return self.answer(204)
            return self.refuse(404, "Not Found", "No mandate exists with token " + parts[4])
        self.refuse(404, "Not Found", "No route matches")

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", PORT), Mollie).serve_forever()
