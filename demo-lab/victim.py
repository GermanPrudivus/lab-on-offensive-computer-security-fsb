#!/usr/bin/env python3
"""Scripted wallet client -- the realistic SSL-strip victim. LAB USE ONLY.

Browsers resist stripping (HSTS preload, HTTPS-first), so the honest victim for
SSL strip is a *non-browser* client -- a mobile app, a script, an IoT device --
that starts on HTTP and follows whatever redirect it is given. This models one.

It narrates each step so you can watch the attack land:
  1. GET http://<domain>/  and inspect the redirect it receives,
  2. if that redirect is still https:// -> TLS held, attack did NOT work,
     if it was rewritten to http:// -> it was STRIPPED, we stay in cleartext,
  3. fetch the transaction and "sign" it, revealing shown-vs-signed.

Usage:
  python3 victim.py                      # defaults to http://127.0.0.1:10000/
  python3 victim.py http://wallet.lab.test/   # in the real Kali chain
"""
from __future__ import annotations

import socket
import sys
import urllib.request

# Resolve IPv4-only, like a plain IPv4 wallet client. getaddrinfo() with the
# default AF_UNSPEC fires parallel A + AAAA queries; the attacker's DNS spoofer
# answers BOTH with an A record, so the AAAA query gets a type-mismatched reply
# that glibc rejects -- failing the whole lookup (EAI_AGAIN). A real IPv4 client
# never sends the AAAA query, so it resolves cleanly. (This also documents a real
# limitation of the tool's DNS spoofer against strict dual-stack resolvers.)
_orig_getaddrinfo = socket.getaddrinfo
def _ipv4_only_getaddrinfo(host, port, family=0, *args, **kwargs):
    return _orig_getaddrinfo(host, port, socket.AF_INET, *args, **kwargs)
socket.getaddrinfo = _ipv4_only_getaddrinfo

G, R, Y, B, DIM, X = "\033[32m", "\033[31m", "\033[33m", "\033[34m", "\033[2m", "\033[0m"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "LabWallet/2.0 (victim)"})
    # Do NOT auto-follow: we want to see the redirect the victim is handed.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    try:
        resp = opener.open(req, timeout=5)
        return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def step(n, msg):
    print(f"\n{B}[{n}]{X} {msg}")


def main():
    base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:10000/").rstrip("/")
    print(f"{DIM}victim wallet starting — entry point {base}/ (cleartext){X}")

    step(1, f"GET {base}/  (the wallet always starts on HTTP)")
    code, headers, _ = fetch(base + "/")
    loc = headers.get("Location", "")
    hsts = headers.get("Strict-Transport-Security")
    print(f"    -> {code}  Location: {loc or '(none)'}")
    print(f"    -> HSTS header present: {'yes' if hsts else 'no'}")

    stripped = loc.startswith("http://")
    step(2, "Inspecting the redirect the wallet was handed")
    if loc.startswith("https://"):
        print(f"    {G}TLS HELD{X}: redirect points to HTTPS. SSL strip did NOT work")
        print(f"    {G}(this is what a secure/HTTPS-first wallet would show).{X}")
    elif stripped:
        print(f"    {R}STRIPPED{X}: the https:// upgrade was rewritten to http://")
        print(f"    {R}and the HSTS header was removed. We stay in cleartext.{X}")
    else:
        print(f"    {Y}no redirect — reaching /app directly over {base.split(':')[0]}{X}")

    app = loc if loc else base + "/app"
    if app.startswith("https://"):
        print(f"\n{G}victim would now switch to TLS and be safe. stopping.{X}")
        return

    step(3, f"Following to {app} and fetching the transaction (still HTTP)")
    tx_url = base + "/api/tx"
    code, _, body = fetch(tx_url)
    text = body.decode("utf-8", "replace")
    import json
    tx = json.loads(text)
    print(f"    shown to user : {B}{tx['display']}{X}")
    print(f"    will be signed: {R}{tx['payload']}{X}")
    print(f"    next hop       : {tx['next']}  "
          f"({'still cleartext!' if tx['next'].startswith('http://') else 'https'})")

    step(4, "User taps 'Sign' — wallet signs the payload, not the display")
    if tx["display"] not in tx["payload"]:
        print(f"    {R}*** SIGNED TRANSACTION != WHAT THE USER SAW ***{X}")
        print(f"    {R}Over this stripped HTTP channel a MITM chose the payload.{X}")
    print(f"\n{DIM}demo over.{X}")


if __name__ == "__main__":
    main()
