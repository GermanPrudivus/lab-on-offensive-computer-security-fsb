#!/usr/bin/env python3
"""Scripted lab wallet client for demo-lab (Linux netns full chain).

Runs the same Solana API flow as the Flutter wallet:
  config -> balances -> (airdrop if needed) -> tx/prepare -> show display ->
  sign API-provided message with sender key -> tx/broadcast -> balances.

It starts on http://api-lab.tera-finance.io/ and follows redirects:
  * normal baseline -> redirect lands on HTTPS normal API, display == payload;
  * attack (DNS spoof + SSL strip) -> stays HTTP to attacker API, display.to is
    the receiver but payload.to is the attacker.

Devnet only. Uses the simulated-api venv (solders).
"""
from __future__ import annotations

import argparse
import base64
import json
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from solders.keypair import Keypair
from solders.hash import Hash
from solders.message import Message
from solders.transaction import Transaction

G, R, Y, B, DIM, X = "\033[32m", "\033[31m", "\033[33m", "\033[34m", "\033[2m", "\033[0m"


class PreserveRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow 307/308 preserving method + body (urllib only handles 301/302)."""

    def _follow(self, req, fp, code, msg, headers):
        location = headers.get("Location")
        if not location:
            return None
        newurl = urllib.parse.urljoin(req.full_url, location)
        new_req = urllib.request.Request(
            newurl,
            data=req.data,
            method=req.get_method(),
            headers=dict(req.headers),
            origin_req_host=req.origin_req_host,
            unverifiable=True,
        )
        fp.read()
        fp.close()
        return self.parent.open(new_req, timeout=getattr(req, "timeout", 20))

    def http_error_308(self, req, fp, code, msg, headers):
        return self._follow(req, fp, code, msg, headers)

    def http_error_307(self, req, fp, code, msg, headers):
        return self._follow(req, fp, code, msg, headers)


def call(base: str, path: str, method: str = "GET", body: dict | None = None,
         context: ssl.SSLContext | None = None) -> tuple[dict, str]:
    """Call the API, following HTTP->HTTPS redirects; return (json, final_url)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "User-Agent": "LabWallet/3 (victim)"},
    )
    opener = urllib.request.build_opener(
        PreserveRedirectHandler(),
        urllib.request.HTTPSHandler(context=context or ssl.create_default_context()),
    )
    with opener.open(req, timeout=20) as resp:
        text = resp.read().decode("utf-8", "replace")
        return (json.loads(text) if text else {}), resp.geturl()


def load_wallets(path: pathlib.Path) -> tuple[Keypair, Keypair]:
    if path.exists():
        try:
            data = json.loads(path.read_text())
            sender = Keypair.from_bytes(base64.b64decode(data["sender"]))
            receiver = Keypair.from_bytes(base64.b64decode(data["receiver"]))
            return sender, receiver
        except Exception:  # noqa: BLE001
            pass
    sender, receiver = Keypair(), Keypair()
    path.write_text(json.dumps({
        "sender": base64.b64encode(bytes(sender)).decode(),
        "receiver": base64.b64encode(bytes(receiver)).decode(),
        "note": "LAB ONLY devnet keys",
    }, indent=2) + "\n")
    path.chmod(0o600)
    return sender, receiver


def step(n: int, text: str) -> None:
    print(f"\n{B}[{n}]{X} {text}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default="http://api-lab.tera-finance.io")
    ap.add_argument("--amount", type=float, default=0.01)
    ap.add_argument("--wallet-file", default=str(pathlib.Path(__file__).with_name("victim-wallet.json")))
    ap.add_argument("--insecure", action="store_true", default=True,
                    help="accept lab self-signed certs in demo-lab (default true)")
    ap.add_argument("--no-airdrop", action="store_true")
    ap.add_argument("--no-broadcast", action="store_true")
    args = ap.parse_args()

    ctx = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()
    sender, receiver = load_wallets(pathlib.Path(args.wallet_file))
    sender_pk, receiver_pk = str(sender.pubkey()), str(receiver.pubkey())
    base = args.base_url
    print(f"{DIM}victim wallet: entry={base}/ sender={sender_pk[:8]}… receiver={receiver_pk[:8]}…{X}")

    step(1, f"GET {base}/api/v1/config (HTTP entry; follows redirect if any)")
    config, final_url = call(base, "/api/v1/config", context=ctx)
    scheme = final_url.split(":", 1)[0]
    print(f"    final URL: {final_url}  [{G}HTTPS{X}]" if scheme == "https" else
          f"    final URL: {final_url}  [{R}HTTP (stripped){X}]")
    print(f"    cluster={config.get('cluster')}")

    step(2, "GET balances")
    bal, _ = call(base, f"/api/v1/balances?pubkeys={sender_pk},{receiver_pk}", context=ctx)
    entries = {e["pubkey"]: e for e in bal.get("balances", [])}
    before_sender = entries.get(sender_pk, {}).get("sol")
    before_receiver = entries.get(receiver_pk, {}).get("sol")
    print(f"    sender={before_sender} SOL  receiver={before_receiver} SOL")

    step(3, "fund sender if needed (devnet airdrop)")
    if not args.no_airdrop and (before_sender is None or before_sender < args.amount + 0.002):
        try:
            ad, _ = call(base, "/api/v1/airdrop", "POST",
                         {"pubkey": sender_pk, "sol": 1.0}, context=ctx)
            print(f"    airdrop: confirmed={ad.get('confirmed')} sig={ad.get('signature')}")
            time.sleep(1)
            bal, _ = call(base, f"/api/v1/balances?pubkeys={sender_pk},{receiver_pk}", context=ctx)
            entries = {e["pubkey"]: e for e in bal.get("balances", [])}
            before_sender = entries.get(sender_pk, {}).get("sol")
            before_receiver = entries.get(receiver_pk, {}).get("sol")
            print(f"    balances: sender={before_sender} receiver={before_receiver}")
        except Exception as exc:  # noqa: BLE001
            print(f"    {Y}airdrop failed: {exc}{X}")

    step(4, "POST /api/v1/tx/prepare and inspect display vs payload")
    tx, _ = call(base, "/api/v1/tx/prepare", "POST", {
        "sender": sender_pk,
        "receiver": receiver_pk,
        "amount_sol": args.amount,
    }, context=ctx)
    display, payload = tx["display"], tx["payload"]
    print(f"    shown to user : {B}{display['description']}{X}")
    print(f"    shown to      : {display['to']}")
    print(f"    actually signs: {R}{payload['to']}{X} ({payload['amount_sol']} SOL)")
    differ = display["to"] != payload["to"]

    step(5, "sign API message with sender key")
    message = Message.from_bytes(base64.b64decode(payload["message"]))
    blockhash = Hash.from_string(payload["recent_blockhash"])
    signed_tx = Transaction([sender], message, blockhash)
    signed_b64 = base64.b64encode(bytes(signed_tx)).decode("ascii")
    print(f"    signed transaction {len(bytes(signed_tx))} bytes")

    step(6, "POST /api/v1/tx/broadcast")
    if args.no_broadcast:
        print("    --no-broadcast set; skipping")
    else:
        try:
            result, _ = call(base, "/api/v1/tx/broadcast", "POST",
                             {"transaction": signed_b64, "confirm": True}, context=ctx)
            print(f"    signature={result.get('signature')}")
            print(f"    confirmed={result.get('confirmed')} status={result.get('confirmation_status')} err={result.get('err')}")
            time.sleep(1)
            bal2, _ = call(base, f"/api/v1/balances?pubkeys={sender_pk},{receiver_pk}", context=ctx)
            after = {e["pubkey"]: e for e in bal2.get("balances", [])}
            after_sender = after.get(sender_pk, {}).get("sol")
            after_receiver = after.get(receiver_pk, {}).get("sol")
            print(f"    balances after: sender={after_sender} receiver={after_receiver}")
            if differ:
                moved_to_receiver = (
                    after_receiver is not None and before_receiver is not None
                    and after_receiver > before_receiver
                )
                print(f"\n    {R}*** DISPLAY != SIGNED PAYLOAD ***{X}")
                print(f"    receiver gained? {moved_to_receiver}")
                if not moved_to_receiver:
                    print(f"    {R}Receiver did NOT receive; attacker wallet received the transfer.{X}")
            else:
                print(f"    display matches payload -> normal transfer")
        except Exception as exc:  # noqa: BLE001
            print(f"    {R}broadcast failed: {exc}{X}")
            return 1
    print(f"\n{DIM}demo victim done.{X}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except urllib.error.URLError as exc:
        raise SystemExit(f"[!] could not reach API: {exc}")
