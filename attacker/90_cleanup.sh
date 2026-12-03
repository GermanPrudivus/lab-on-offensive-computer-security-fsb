#!/usr/bin/env bash
# Phase: Laboratory cleanup. Remove NAT, disable forwarding, drop any port-53
# redirect. Stop mitm.py with Ctrl+C first (it restores ARP on exit).
# Run as root. Source lab.env first.
set -uo pipefail
: "${IFACE:?set IFACE (source lab.env)}"

echo "[*] Removing MASQUERADE on ${IFACE}"
iptables -t nat -D POSTROUTING -o "${IFACE}" -j MASQUERADE 2>/dev/null || true

echo "[*] Removing any lab port-53 redirect"
iptables -t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true

echo "[*] Disabling IPv4 forwarding"
sysctl -w net.ipv4.ip_forward=0 >/dev/null

echo "[+] Attacker machine restored. Also stop the simulated API on the VPS,"
echo "    and confirm the test phone's gateway/DNS are back to normal."
