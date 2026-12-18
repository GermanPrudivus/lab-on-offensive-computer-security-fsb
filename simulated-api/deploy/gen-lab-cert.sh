#!/usr/bin/env bash
# Generate a LAB-ONLY certificate authority + server certificate for the
# simulated API's hostname, so the test device can be made to trust HTTPS to
# this server.
#
#
# ---------------
# SSL stripping (attack doc Phase 6) is expected to FAIL against a wallet that
# enforces HTTPS/HSTS/pinning. The honest fallback for the lab is to serve the
# API over *real* HTTPS using a certificate that YOUR OWN test device trusts,
# then test the signing-interface weakness (Phase 7) on its own. A public CA
# will never issue a cert for a hostname you do not control (e.g.
# api.example-lab.test) -- that refusal is itself a result to record. So we
# stand up a throwaway local CA, install ITS root on the test device, and sign a
# server cert with it.
#
# LAB USE ONLY. Generates files under ./lab-tls/. Requires openssl.
#   bash deploy/gen-lab-cert.sh api.example-lab.test            # hostname only
#   bash deploy/gen-lab-cert.sh api.example-lab.test 203.0.113.10   # + IP SAN
set -euo pipefail

HOSTNAME_ARG="${1:-api.example-lab.test}"
IP_SAN="${2:-}"
OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/lab-tls"
DAYS="${DAYS:-825}"   # <= 825 so iOS/macOS accept the leaf cert's lifetime

if ! command -v openssl >/dev/null 2>&1; then
  echo "[!] openssl not found. Install it (apt install openssl) and re-run." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

echo "[*] Output dir : $OUT_DIR"
echo "[*] Hostname   : $HOSTNAME_ARG"
[ -n "$IP_SAN" ] && echo "[*] IP SAN     : $IP_SAN"

# --- 1. Local root CA (self-signed). Install THIS on the test device. ---------
if [ ! -f lab-ca.key ]; then
  echo "[*] Creating lab root CA"
  openssl genrsa -out lab-ca.key 4096
  openssl req -x509 -new -nodes -key lab-ca.key -sha256 -days 3650 \
    -subj "/O=FSB OCS Lab/CN=FSB OCS Lab Root CA" \
    -out lab-ca.pem
else
  echo "[*] Reusing existing lab-ca.key / lab-ca.pem"
fi

# --- 2. Server key + CSR for the API hostname --------------------------------
echo "[*] Creating server key + CSR"
openssl genrsa -out privkey.pem 2048
openssl req -new -key privkey.pem \
  -subj "/O=FSB OCS Lab/CN=${HOSTNAME_ARG}" \
  -out server.csr

# --- 3. Subject Alternative Names (modern clients ignore CN; SAN is required) -
SAN="DNS:${HOSTNAME_ARG}"
[ -n "$IP_SAN" ] && SAN="${SAN},IP:${IP_SAN}"
cat > server-ext.cnf <<EOF
subjectAltName = ${SAN}
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF

# --- 4. Sign the server cert with the lab CA, build the fullchain Nginx wants -
echo "[*] Signing server certificate with the lab CA (${DAYS} days)"
openssl x509 -req -in server.csr -CA lab-ca.pem -CAkey lab-ca.key \
  -CAcreateserial -days "$DAYS" -sha256 \
  -extfile server-ext.cnf -out server.pem
cat server.pem lab-ca.pem > fullchain.pem

rm -f server.csr server-ext.cnf

echo "[+] Done. Wrote lab-ca.pem, fullchain.pem, privkey.pem to:"
echo "      $OUT_DIR"
echo "    Next steps (Nginx wiring + trusting the CA on your test device) are in"
echo "    the comment at the top of this script."
