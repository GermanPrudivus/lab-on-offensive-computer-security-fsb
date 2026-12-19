#!/usr/bin/env python3
"""Tiny normal DNS responder for demo-lab (lab only).

Before the attack, the victim resolves api-lab.tera-finance.io via the lab
gateway (10.0.0.1) to the normal API IP. After ARP/DNS poisoning, queries are
intercepted by the attacker's spoofer instead.
"""
from __future__ import annotations

import argparse
import socket
import struct


def _decode_name(data: bytes, offset: int = 12) -> tuple[str, int]:
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        labels.append(data[offset : offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels).lower(), offset


def _answer(query: bytes, domain: str, ipv4: str) -> bytes:
    if len(query) < 12:
        return b""
    txid = query[:2]
    qname, q_end = _decode_name(query)
    if q_end + 4 > len(query):
        return b""
    qtype, qclass = struct.unpack("!HH", query[q_end : q_end + 4])
    question = query[12 : q_end + 4]
    # QR=1 AA=1 RD copied RA=1 RCODE=0
    flags = b"\x85\x80"
    if qname != domain.lower():
        return txid + flags + struct.pack("!HHHH", 1, 0, 0, 0) + question
    if qtype == 1:  # A
        header = txid + flags + struct.pack("!HHHH", 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton(ipv4)
        )
        return header + question + answer
    # AAAA / other -> NOERROR NODATA
    return txid + flags + struct.pack("!HHHH", 1, 0, 0, 0) + question


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="10.0.0.1")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--domain", default="api-lab.tera-finance.io")
    ap.add_argument("--ip", default="10.0.0.1")
    args = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    print(f"[dns-normal] {args.host}:{args.port} {args.domain} -> {args.ip}", flush=True)
    while True:
        data, addr = sock.recvfrom(4096)
        reply = _answer(data, args.domain, args.ip)
        if reply:
            sock.sendto(reply, addr)


if __name__ == "__main__":
    main()
