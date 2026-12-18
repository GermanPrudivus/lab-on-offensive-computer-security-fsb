#!/usr/bin/env bash
# Tear down the netns MITM lab. Deleting the namespaces removes all of the
# attacker's iptables/forwarding/ARP state with them -- no `attack restore`
# needed, because that state lived only inside the attacker namespace.
set -uo pipefail
if [[ $EUID -ne 0 ]]; then echo "run as root:  sudo bash $0" >&2; exit 1; fi

HERE="$(cd "$(dirname "$0")" && pwd)"

echo "[lab] stopping wallet server + ARP responder…"
pkill -f "$HERE/server.py" 2>/dev/null || true
pkill -f "$HERE/arp_responder.py" 2>/dev/null || true
pkill -f "netns-victim-bg-ping" 2>/dev/null || true

echo "[lab] clearing arptables rule (gateway ARP reply drop)…"
command -v arptables >/dev/null 2>&1 && arptables -F 2>/dev/null || true

echo "[lab] deleting namespaces + bridge…"
ip netns del victim   2>/dev/null || true
ip netns del attacker 2>/dev/null || true
ip link  del labbr0   2>/dev/null || true

echo "[lab] clearing victim DNS override…"
rm -f /etc/netns/victim/resolv.conf 2>/dev/null || true
rmdir /etc/netns/victim 2>/dev/null || true

echo "[lab] done — Kali networking is back to normal."
