#!/usr/bin/env bash
# Phase 3: enable IP forwarding + NAT (MASQUERADE) on the attacker machine so
# the test phone keeps internet connectivity while traffic passes through us.
# Lab use only. Run as root. Source lab.env first.
set -euo pipefail
: "${IFACE:?set IFACE (source lab.env)}"

echo "[*] Enabling IPv4 forwarding"
sysctl -w net.ipv4.ip_forward=1 >/dev/null

echo "[*] Adding MASQUERADE on ${IFACE}"
iptables -t nat -C POSTROUTING -o "${IFACE}" -j MASQUERADE 2>/dev/null \
  || iptables -t nat -A POSTROUTING -o "${IFACE}" -j MASQUERADE

echo "[+] Forwarding + NAT enabled. Verify the phone still has internet."
