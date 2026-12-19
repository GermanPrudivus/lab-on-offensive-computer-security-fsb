#!/usr/bin/env bash
# Tear down the demo-lab netns lab + host NAT/DNS/API helpers.
set -uo pipefail
if [[ $EUID -ne 0 ]]; then echo "run as root:  sudo bash $0" >&2; exit 1; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="$HERE/state"
BR=labbr0

echo "[lab] stopping helper processes…"
if [[ -d "$STATE" ]]; then
  for f in "$STATE"/*.pid; do
    [[ -f "$f" ]] || continue
    pid="$(cat "$f" 2>/dev/null || true)"
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done
fi
pkill -f "$HERE/arp_responder.py" 2>/dev/null || true
pkill -f "netns-victim-bg-ping" 2>/dev/null || true
pkill -f "$HERE/dns_normal.py" 2>/dev/null || true
pkill -f "$HERE/http_redirect.py" 2>/dev/null || true
pkill -f "uvicorn main:app.*--port 443" 2>/dev/null || true

echo "[lab] clearing arptables rule…"
command -v arptables >/dev/null 2>&1 && arptables -F 2>/dev/null || true

echo "[lab] restoring host forwarding/NAT state…"
HOST_STATE="$STATE/host-state"
if [[ -f "$HOST_STATE" ]]; then
  # shellcheck disable=SC1090
  source "$HOST_STATE"
  if [[ "${FWD_ACCEPT_ADDED:-0}" == "1" ]]; then
    iptables -D FORWARD -s 10.0.0.0/24 -j ACCEPT 2>/dev/null || true
  fi
  if [[ "${NAT_ADDED:-0}" == "1" ]]; then
    iptables -t nat -D POSTROUTING -s 10.0.0.0/24 ! -o "$BR" -j MASQUERADE 2>/dev/null || true
  fi
  if [[ -n "${FWD_PRIOR:-}" ]]; then
    sysctl -qw "net.ipv4.ip_forward=$FWD_PRIOR" || true
  fi
  rm -f "$HOST_STATE"
fi

echo "[lab] deleting namespaces + bridge…"
ip netns del victim   2>/dev/null || true
ip netns del attacker 2>/dev/null || true
ip link  del "$BR"    2>/dev/null || true

echo "[lab] clearing netns DNS overrides…"
rm -rf /etc/netns/victim /etc/netns/attacker 2>/dev/null || true
rm -f "$STATE"/*.pid 2>/dev/null || true
echo "[lab] done — Kali networking is back to normal."
