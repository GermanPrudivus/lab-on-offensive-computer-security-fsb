#!/usr/bin/env python3
"""Generate the single attacker Solana devnet wallet for the lab.

Prints the public key (set as ATTACKER_PUBKEY on both API deployments) and
writes the secret key to a git-ignored local file for optional offline use.
Never commit the secret file or use this wallet for real funds.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from solana_lab import generate_attacker_wallet


def main() -> int:
    base = pathlib.Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--out",
        default=str(base / "attacker-wallet.json"),
        help="git-ignored secret output path",
    )
    ap.add_argument("--no-write", action="store_true", help="print pubkey only")
    args = ap.parse_args()

    pubkey, seed64 = generate_attacker_wallet()
    print(f"ATTACKER_PUBKEY={pubkey}")
    if not args.no_write:
        out = pathlib.Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "cluster": "devnet",
            "pubkey": pubkey,
            "keypair_base64": seed64,
            "note": "LAB ONLY devnet wallet; never commit or use real funds",
        }
        out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(out, 0o600)
        except OSError:
            pass
        print(f"wrote secret keypair to {out} (chmod 600, git-ignored)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
