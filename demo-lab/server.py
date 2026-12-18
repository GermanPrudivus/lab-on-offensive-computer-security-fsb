#!/usr/bin/env python3
"""Deliberately strippable mock wallet ("victim v2") -- LAB USE ONLY.

This stands in for the wallet's backend (the VPS behind nginx in the real lab).
It is intentionally weak so SSL strip can be demonstrated:

  * it serves over HTTPS, but the entry point `/` answers *any* scheme with a
    301 to https://<domain>/app  -> the upgrade a strip attack removes,
  * it sends HSTS, but a stripping proxy can drop that header,
  * it pins nothing and runs a plain HTTP bridge on :80 as well,
  * its signing endpoint returns a human-readable `display` that differs from
    the machine-signed `payload` ("shown tx != signed tx").

A real wallet would be HTTPS-first (HSTS preload + cert pinning) and none of
this would work -- that is the limitation we document, not a bug to fix.

Runs two listeners sharing one handler:
  * HTTPS on WALLET_HTTPS_PORT (default 8443) -- what the strip proxy bridges to,
  * HTTP  on WALLET_HTTP_PORT  (default 8080; set 80 on the lab server) -- the
    cleartext entry the victim first touches in the real ARP/DNS chain.

Env: WALLET_DOMAIN, WALLET_HTTPS_PORT, WALLET_HTTP_PORT, WALLET_CERT, WALLET_KEY.
"""
from __future__ import annotations

import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOMAIN = os.environ.get("WALLET_DOMAIN", "wallet.lab.test")
HTTPS_PORT = int(os.environ.get("WALLET_HTTPS_PORT", "8443"))
HTTP_PORT = int(os.environ.get("WALLET_HTTP_PORT", "8080"))
HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.environ.get("WALLET_CERT", os.path.join(HERE, "certs", "cert.pem"))
KEY = os.environ.get("WALLET_KEY", os.path.join(HERE, "certs", "key.pem"))

# The weakness in one place: what the user is SHOWN vs what actually gets SIGNED.
TX_DISPLAY = "Send 0.010 ETH to my own savings wallet"
TX_PAYLOAD = "APPROVE transfer: unlimited allowance -> 0xATTACKER_DRAINER"

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LabWallet</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; font-family:-apple-system,Segoe UI,Roboto,sans-serif;
         background:#0b0f17; color:#e6edf3; }
  .bar { padding:14px 20px; font-weight:600; letter-spacing:.3px; }
  .secure { background:#06351f; color:#3fb950; }
  .stripped { background:#4a0d0d; color:#ff7b72;
              animation: pulse 1s ease-in-out infinite; }
  @keyframes pulse { 50% { filter:brightness(1.5); } }
  .wrap { max-width:560px; margin:40px auto; padding:0 20px; }
  .card { background:#111826; border:1px solid #223049; border-radius:14px;
          padding:22px; margin-top:20px; }
  h1 { font-size:22px; margin:0 0 4px; }
  .muted { color:#8b98a9; font-size:13px; }
  .tx { font-size:15px; margin:10px 0; }
  .shown { color:#58a6ff; }
  .signed { color:#ff7b72; font-family:ui-monospace,Menlo,monospace; font-size:13px;
            word-break:break-all; display:none; }
  .signed.reveal { display:block; }
  button { background:#238636; color:#fff; border:0; padding:12px 18px;
           border-radius:10px; font-size:15px; cursor:pointer; margin-top:8px; }
  .warn { color:#ff7b72; font-weight:600; margin-top:14px; display:none; }
  .warn.reveal { display:block; }
  code { background:#0b0f17; padding:2px 6px; border-radius:6px; }
</style></head>
<body>
  <div id="bar" class="bar">checking connection…</div>
  <div class="wrap">
    <div class="card">
      <h1>LabWallet <span class="muted">· demo</span></h1>
      <div class="muted">Confirm this transaction to continue.</div>
      <div class="tx">You are about to: <span class="shown" id="display">…</span></div>
      <button id="sign">Sign transaction</button>
      <div class="muted" style="margin-top:14px">Actually signed payload:</div>
      <div class="signed" id="signed">…</div>
      <div class="warn" id="warn"></div>
    </div>
    <p class="muted">Lab demo. The banner reflects <code>location.protocol</code>:
      green when TLS is intact, red when an SSL-strip MITM has downgraded you.</p>
  </div>
<script>
  const http = location.protocol === "http:";
  const bar = document.getElementById("bar");
  if (http) {
    bar.textContent = "⚠  CONNECTION DOWNGRADED — this page was delivered over HTTP (SSL STRIPPED). Anything you do here is visible and modifiable by a MITM.";
    bar.className = "bar stripped";
  } else {
    bar.textContent = "🔒  Secure — delivered over HTTPS (TLS intact).";
    bar.className = "bar secure";
  }
  fetch("/api/tx").then(r => r.json()).then(tx => {
    document.getElementById("display").textContent = tx.display;
    document.getElementById("signed").textContent = tx.payload;
  });
  document.getElementById("sign").onclick = () => {
    document.getElementById("signed").classList.add("reveal");
    const w = document.getElementById("warn");
    w.classList.add("reveal");
    w.textContent = http
      ? "You were SHOWN one transaction but your wallet SIGNED a different payload — and over HTTP a MITM chose it. This is the signing-interface weakness."
      : "Notice the signed payload differs from what you were shown. Over HTTPS a MITM can't reach it; strip the TLS and they can.";
  };
</script>
</body></html>
"""


class Wallet(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print(f"[server] {self.address_string()} {fmt % args}")

    def _send(self, code, body=b"", ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/login"):
            # The upgrade an SSL-strip attack removes.
            self._send(
                301, b"",
                extra={
                    "Location": f"https://{DOMAIN}/app",
                    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                },
            )
            return
        if path == "/app":
            self._send(200, PAGE.encode("utf-8"),
                       extra={"Strict-Transport-Security": "max-age=63072000"})
            return
        if path == "/api/tx":
            body = (
                '{"display":"%s","payload":"%s","next":"https://%s/sign"}'
                % (TX_DISPLAY, TX_PAYLOAD, DOMAIN)
            ).encode("utf-8")
            self._send(200, body, ctype="application/json")
            return
        self._send(404, b"not found", ctype="text/plain")


def serve(server, label):
    print(f"[server] {label} ready")
    server.serve_forever()


def main():
    https = ThreadingHTTPServer(("0.0.0.0", HTTPS_PORT), Wallet)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    https.socket = ctx.wrap_socket(https.socket, server_side=True)

    http = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), Wallet)

    print(f"[server] domain={DOMAIN}")
    print(f"[server] HTTPS  https://0.0.0.0:{HTTPS_PORT}  (strip proxy bridges here)")
    print(f"[server] HTTP   http://0.0.0.0:{HTTP_PORT}   (cleartext entry / :80 in lab)")
    t = threading.Thread(target=serve, args=(https, "HTTPS"), daemon=True)
    t.start()
    try:
        serve(http, "HTTP")
    except KeyboardInterrupt:
        print("\n[server] bye")


if __name__ == "__main__":
    main()
