#!/usr/bin/env python3
"""A stand-in for a mail server, for try-mail.sh.

Usage: smtp-stub.py PORT OUTBOX

Every message it takes is appended to OUTBOX as one line of JSON: who it is
to and from, its subject and its text, both decoded. While a file named
OUTBOX.refuse exists it turns every message down with a temporary error, as
a mail server does when it is busy.
"""
import base64
import email
import email.header
import json
import os
import socketserver
import sys

PORT, OUTBOX = int(sys.argv[1]), sys.argv[2]


class Session(socketserver.StreamRequestHandler):
    def say(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        self.say("220 stub ready")
        sender, to = None, None
        while True:
            line = self.rfile.readline()
            if not line:
                return
            command = line.decode(errors="replace").rstrip("\r\n")
            upper = command.upper()
            if upper.startswith("EHLO"):
                self.say("250-stub")
                self.say("250 8BITMIME")
            elif upper.startswith("MAIL FROM:"):
                sender = command[10:].strip("<> ")
                self.say("250 ok")
            elif upper.startswith("RCPT TO:"):
                to = command[8:].strip("<> ")
                self.say("250 ok")
            elif upper == "DATA":
                self.say("354 go on")
                lines = []
                while True:
                    data = self.rfile.readline()
                    if not data or data == b".\r\n":
                        break
                    lines.append(data[1:] if data.startswith(b"..") else data)
                if os.path.exists(OUTBOX + ".refuse"):
                    self.say("451 busy, try again later")
                    continue
                message = email.message_from_bytes(b"".join(lines))
                subject = str(email.header.make_header(email.header.decode_header(message["Subject"])))
                text = base64.b64decode(message.get_payload()).decode()
                with open(OUTBOX, "a") as out:
                    out.write(json.dumps({"to": to, "from": sender, "from_header": message["From"], "subject": subject,
                                          "date": message["Date"], "text": text}) + "\n")
                self.say("250 taken")
            elif upper == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("502 not understood")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


Server(("0.0.0.0", PORT), Session).serve_forever()
