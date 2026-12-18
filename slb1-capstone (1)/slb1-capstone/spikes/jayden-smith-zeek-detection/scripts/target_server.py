#!/usr/bin/env python3
"""
Test target for the Zeek spike. Run this on the TARGET machine (the one running Zeek).

Serves:
  http://0.0.0.0:80      small pages (normal traffic)
  https://0.0.0.0:8443   small pages plus /bigfile.bin (the large-transfer TLS anomaly)
  /secure/...            same files, but behind HTTP Basic auth (phase 2, host-log signal)

Every request is written as one JSON line to host_access.log (the "host log" for FR-09):
time, client IP, server port, method, path, status, response bytes, username tried, user agent.
Failed logins (401) are logged too, which is what the correlation rules look for.

Test accounts (fake, for the spike only): backup / backup-pass, admin / Summer2026!

    sudo python3 target_server.py            # port 80 needs root; or use --http-port 8080

Creates a self-signed certificate and a 50 MB bigfile.bin in ./target_www on first run.
Authorized private test networks only.
"""
import argparse
import base64
import json
import os
import ssl
import subprocess
import threading
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
WWW = os.path.join(HERE, "target_www")
ACCESS_LOG = os.environ.get("HOST_LOG", os.path.join(HERE, "host_access.log"))
USERS = {"backup": "backup-pass", "admin": "Summer2026!"}
_log_lock = threading.Lock()


def prepare():
    os.makedirs(WWW, exist_ok=True)
    index = os.path.join(WWW, "index.html")
    if not os.path.exists(index):
        with open(index, "w") as fh:
            fh.write("<html><body>spike target</body></html>\n")
    big = os.path.join(WWW, "bigfile.bin")
    if not os.path.exists(big):
        with open(big, "wb") as fh:
            for _ in range(50):
                fh.write(os.urandom(1024 * 1024))
    cert, key = os.path.join(WWW, "..", "cert.pem"), os.path.join(WWW, "..", "key.pem")
    if not (os.path.exists(cert) and os.path.exists(key)):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "30", "-subj", "/CN=spike-target"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


class Quiet(SimpleHTTPRequestHandler):
    """Static file handler with optional Basic auth under /secure/ and a JSON access log."""

    def log_message(self, *args):
        pass

    def translate_path(self, path):
        if path.startswith("/secure/") or path == "/secure":
            path = path[len("/secure"):] or "/"
        return super().translate_path(path)

    def _user_tried(self):
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                return base64.b64decode(header[6:]).decode().split(":", 1)
            except Exception:
                pass
        return None

    def send_response(self, code, message=None):
        self._status = code
        super().send_response(code, message)

    def send_header(self, keyword, value):
        if keyword.lower() == "content-length":
            try:
                self._bytes = int(value)
            except ValueError:
                pass
        super().send_header(keyword, value)

    def do_GET(self):
        self._status, self._bytes = 0, 0
        started = time.time()
        creds = self._user_tried()
        try:
            if self.path.startswith("/secure"):
                if not creds or USERS.get(creds[0]) != (creds[1] if len(creds) > 1 else None):
                    body = b"auth required\n"
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="spike"')
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            super().do_GET()
        finally:
            record = {
                "ts": round(started, 6),
                "client_ip": self.client_address[0],
                "server_port": self.server.server_address[1],
                "method": "GET",
                "path": self.path,
                "status": self._status,
                "resp_bytes": self._bytes,
                "username": creds[0] if creds else None,
                "user_agent": self.headers.get("User-Agent"),
            }
            with _log_lock, open(ACCESS_LOG, "a") as fh:
                fh.write(json.dumps(record) + "\n")


def serve(port, tls_files=None):
    handler = partial(Quiet, directory=WWW)
    srv = ThreadingHTTPServer(("0.0.0.0", port), handler)
    if tls_files:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls_files)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--https-port", type=int, default=8443)
    args = ap.parse_args()
    cert, key = prepare()
    threading.Thread(target=serve, args=(args.http_port,), daemon=True).start()
    print(f"HTTP on {args.http_port}, HTTPS on {args.https_port}. Host log: {ACCESS_LOG}. Ctrl-C to stop.")
    try:
        serve(args.https_port, (cert, key))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
