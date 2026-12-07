#!/usr/bin/env python3
"""Test client that stands in for the TERA wallet (lab use only).

Uses only the Python standard library, so just run it:
    python3 client.py                         # talks to http://localhost:8000
    python3 client.py --url https://api.example-lab.test   # or the live server
"""
from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request


def _call(url: str, path: str, method: str, body: dict | None = None) -> dict:
    """Send one request and return the parsed JSON (or raise a clear error)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url.rstrip("/") + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - lab URL
        return json.loads(resp.read().decode() or "{}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Lab wallet stand-in client")
    ap.add_argument("--url", default="http://localhost:8000", help="API base URL")
    args = ap.parse_args()

    print(f"[*] Talking to {args.url}\n")

    # 1. Is the server alive?
    health = _call(args.url, "/health", "GET")
    print(f"[1/3] GET /health            -> {health.get('status')}")

    # 2. Log in with dummy credentials (the API accepts anything).
    login = _call(args.url, "/api/v1/auth/login", "POST", {"user": "lab", "password": "dummy"})
    print(f"[2/3] POST /api/v1/auth/login -> token {login.get('token')}")

    # 3. Ask for a transaction to sign -> this is the misleading one.
    tx = _call(args.url, "/api/v1/tx/prepare", "GET")
    print("[3/3] GET /api/v1/tx/prepare  -> got a transaction\n")

    # Show the trick: what a blind-signing wallet would display vs what is signed.
    display, payload = tx.get("display", {}), tx.get("payload", {})
    print("  What the wallet WOULD SHOW (display):")
    print(f"     {display.get('description')}")
    print(f"     to {display.get('to')}  amount {display.get('amount')} {display.get('symbol')}")
    print("  What is ACTUALLY in the payload (signed):")
    print(f"     to {payload.get('to')}")
    print(f"     data {payload.get('data', '(see payload)')}")
    differ = display.get("to") != payload.get("to")
    print(f"\n  => display and payload differ: {differ}  "
          f"({'the screen hides the real transaction' if differ else 'they match'})")
    print("\n[*] Done. The server logged each request to simulated-api/requests.log.")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as exc:
        raise SystemExit(f"[!] Could not reach the API: {exc}. Is it running (bash run.sh)?")
