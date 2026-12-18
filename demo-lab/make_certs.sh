#!/usr/bin/env bash
# Generate a self-signed lab cert for the mock wallet (no CA, not trusted -- fine:
# the strip proxy runs with verify_upstream=False, like the real lab).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DOMAIN="${WALLET_DOMAIN:-wallet.lab.test}"
mkdir -p "$HERE/certs"
if [[ -f "$HERE/certs/cert.pem" && -f "$HERE/certs/key.pem" ]]; then
  echo "certs already exist in $HERE/certs — delete them to regenerate"
  exit 0
fi
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$HERE/certs/key.pem" -out "$HERE/certs/cert.pem" \
  -days 365 -subj "/CN=$DOMAIN" \
  -addext "subjectAltName=DNS:$DOMAIN"
echo "wrote $HERE/certs/cert.pem and key.pem for CN=$DOMAIN"
