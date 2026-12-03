#!/usr/bin/env python3
"""Issue and redeem ten WireGuard device invitations on this relay."""
import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import subprocess
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CODE = re.compile(r"DJ2-[A-Za-z0-9_-]{32}\Z")
MAX_DEVICES = 10


class Rejected(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code


def token_digest(code):
    return hashlib.sha256(code.encode("ascii")).digest()


class Slots:
    def __init__(self, path, apply):
        self.path = path
        self.apply = apply

    def connect(self):
        return sqlite3.connect(self.path, timeout=10)

    def issue(self, destination):
        with closing(self.connect()) as database, database:
            database.execute("""CREATE TABLE IF NOT EXISTS slots (
                id INTEGER PRIMARY KEY CHECK (id BETWEEN 1 AND 10),
                digest BLOB NOT NULL UNIQUE,
                public_key TEXT UNIQUE
            )""")
            if database.execute("SELECT count(*) FROM slots").fetchone()[0]:
                raise ValueError("Codes were already issued")
            codes = ["DJ2-" + secrets.token_urlsafe(24) for _ in range(MAX_DEVICES)]
            database.executemany("INSERT INTO slots (id, digest) VALUES (?, ?)",
                                 [(slot, token_digest(code)) for slot, code in enumerate(codes, 1)])
            with destination.open("x", encoding="utf-8") as stream:
                stream.write("\n".join(codes) + "\n")
                stream.flush()
                os.fsync(stream.fileno())

    def redeem(self, code, public_key):
        if not isinstance(code, str) or not CODE.fullmatch(code) or not isinstance(public_key, str):
            raise Rejected(400, "invalid_code")
        try:
            decoded = base64.b64decode(public_key, validate=True)
        except (binascii.Error, ValueError):
            raise Rejected(400, "invalid_request") from None
        if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode() != public_key:
            raise Rejected(400, "invalid_request")
        with closing(self.connect()) as database, database:
            database.execute("BEGIN IMMEDIATE")
            row = database.execute("SELECT id, public_key FROM slots WHERE digest = ?",
                                   (token_digest(code),)).fetchone()
            if row is None:
                raise Rejected(404, "invalid_code")
            slot, previous_key = row
            if previous_key is not None and previous_key != public_key:
                raise Rejected(409, "used_code")
            other = database.execute("SELECT id FROM slots WHERE public_key = ?", (public_key,)).fetchone()
            if other is not None and other[0] != slot:
                raise Rejected(409, "device_already_enrolled")
            if previous_key is None:
                database.execute("UPDATE slots SET public_key = ? WHERE id = ?", (public_key, slot))
            # Persist the binding before touching WireGuard, so a failed
            # configuration or lost reply can be retried with the same key.
        self.apply(slot, public_key)
        return slot

    def reconcile(self):
        with closing(self.connect()) as database:
            for slot, public_key in database.execute("SELECT id, public_key FROM slots WHERE public_key IS NOT NULL"):
                self.apply(slot, public_key)


class EnrollmentHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, payload):
        data = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/redeem":
            self.reply(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 512:
                raise ValueError()
            request = json.loads(self.rfile.read(length))
            if not isinstance(request, dict) or request.keys() != {"code", "public_key"}:
                raise ValueError()
            slot = self.server.slots.redeem(request["code"], request["public_key"])
            response = {
                "id": f"pc-{slot:02d}",
                "address": f"10.66.49.{slot + 1}/32",
                "public_key": self.server.wg_public_key,
            }
        except Rejected as error:
            self.reply(error.status, {"error": error.code})
        except (ValueError, UnicodeError):
            self.reply(400, {"error": "invalid_request"})
        except (sqlite3.Error, subprocess.SubprocessError, OSError):
            self.reply(503, {"error": "unavailable"})
        else:
            self.reply(200, response)


class EnrollmentServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 24

    def __init__(self, address, slots, certificate, key, wg_public_key):
        super().__init__(address, EnrollmentHandler)
        self.slots = slots
        self.wg_public_key = wg_public_key
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(certificate, key)
        self.workers = threading.BoundedSemaphore(12)

    def process_request(self, socket, address):
        if not self.workers.acquire(blocking=False):
            self.shutdown_request(socket)
            return
        try:
            super().process_request(socket, address)
        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self, socket, address):
        try:
            socket.settimeout(5)
            with self.tls.wrap_socket(socket, server_side=True) as secured:
                self.finish_request(secured, address)
        except OSError:
            pass
        finally:
            socket.close()
            self.workers.release()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", type=Path, default=Path("/var/lib/desjanjador-enrollment/slots.sqlite"))
    commands = parser.add_subparsers(required=True, dest="command")
    issue = commands.add_parser("issue")
    issue.add_argument("output", type=Path)
    serve = commands.add_parser("serve")
    serve.add_argument("--bind", default="51.89.139.114")
    serve.add_argument("--port", type=int, default=8443)
    serve.add_argument("--interface", default="wg-djprod")
    serve.add_argument("--cert", default="/etc/desjanjador-enrollment/server.pem")
    serve.add_argument("--key", default="/etc/desjanjador-enrollment/server.key")
    args = parser.parse_args()
    if args.command == "issue":
        Slots(args.db, None).issue(args.output)
        return

    def apply(slot, public_key):
        subprocess.run(["/usr/bin/wg", "set", args.interface, "peer", public_key,
                        "allowed-ips", f"10.66.49.{slot + 1}/32"],
                       check=True, timeout=4, capture_output=True)

    slots = Slots(args.db, apply)
    wg_public_key = subprocess.check_output(
        ["/usr/bin/wg", "show", args.interface, "public-key"], text=True, timeout=3).strip()
    slots.reconcile()
    with EnrollmentServer((args.bind, args.port), slots, args.cert, args.key, wg_public_key) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
