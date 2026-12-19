#!/usr/bin/env python3
"""Stand-in API client for the Solana wallet lab (devnet only).

Run with the API venv so solders is available:
    .venv/bin/python client.py --url http://127.0.0.1:8000
    .venv/bin/python client.py --url https://api-lab.tera-finance.io

It checks health/config/balance and requests a prepared transaction, showing
display vs payload. It does not sign or broadcast.
"""
from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request

from solders.keypair import Keypair


def _call(url: str, path: str, method: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url.rstrip("/") + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - lab URL
        return json.loads(resp.read().decode() or "{}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Lab API stand-in client")
    ap.add_argument("--url", default="http://localhost:8000", help="API base URL")
    ap.add_argument("--sender", default=None)
    ap.add_argument("--receiver", default=None)
    ap.add_argument("--amount", type=float, default=0.01)
    args = ap.parse_args()
    sender = args.sender or str(Keypair().pubkey())
    receiver = args.receiver or str(Keypair().pubkey())

    print(f"[*] Talking to {args.url}\n")
    health = _call(args.url, "/health", "GET")
    print(f"[1/4] GET  /health            -> {health.get('status')} ({health.get('chain')})")

    config = _call(args.url, "/api/v1/config", "GET")
    print(f"[2/4] GET  /api/v1/config     -> cluster={config.get('cluster')} (no attacker pubkey)")

    balances = _call(args.url, f"/api/v1/balances?pubkeys={sender}", "GET")
    sol = balances.get("balances", [{}])[0].get("sol")
    print(f"[3/4] GET  /api/v1/balances   -> sender balance {sol} SOL")

    tx = _call(
        args.url,
        "/api/v1/tx/prepare",
        "POST",
        {"sender": sender, "receiver": receiver, "amount_sol": args.amount},
    )
    print(f"[4/4] POST /api/v1/tx/prepare -> {tx.get('txId')} role={tx.get('mode')}")
    display, payload = tx.get("display", {}), tx.get("payload", {})
    print("\n  Wallet confirmation would SHOW:")
    print(f"     {display.get('description')}")
    print(f"     to {display.get('to')}  amount {display.get('amount')} {display.get('symbol')}")
    print("  Encoded Solana payload ACTUALLY signs:")
    print(f"     to {payload.get('to')}  amount {payload.get('amount_sol')} SOL")
    print(f"     destination is attacker: {payload.get('destinationIsAttacker')}")
    print(f"\n[*] Done. Requests logged to simulated-api/requests.log")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.URLError as exc:
        raise SystemExit(f"[!] Could not reach the API: {exc}. Is it running (bash run.sh)?")
