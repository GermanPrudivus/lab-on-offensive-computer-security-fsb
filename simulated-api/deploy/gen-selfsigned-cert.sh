#!/usr/bin/env bash
# Generate a self-signed TLS cert for the attacker API on Kali (lab only).
# The phone never trusts this cert; the strip proxy talks to it with
# verify_upstream=False and serves stripped HTTP to the phone.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
API_DIR="$(cd "$HERE/.." && pwd)"
DOMAIN="${DOMAIN:-api-lab.tera-finance.io}"
CERT_DIR="${CERT_DIR:-$API_DIR/certs}"
mkdir -p "$CERT_DIR"
if [[ -f "$CERT_DIR/cert.pem" && -f "$CERT_DIR/key.pem" ]]; then
  echo "certs already exist in $CERT_DIR"
  exit 0
fi
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" \
  -days 365 -subj "/CN=$DOMAIN" \
  -addext "subjectAltName=DNS:$DOMAIN"
chmod 600 "$CERT_DIR/key.pem"
echo "wrote $CERT_DIR/cert.pem and key.pem for CN=$DOMAIN"
