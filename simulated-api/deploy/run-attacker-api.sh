#!/usr/bin/env bash
# Run the attacker API copy on Kali:
#   API_ROLE=attacker, direct uvicorn HTTPS :443 with a self-signed cert.
# Lab use only. Requires root for port 443 and ATTACKER_PUBKEY in env/.env.
set -euo pipefail
API_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$API_DIR"

if [[ -f "$API_DIR/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$API_DIR/.env"
  set +a
fi

export API_ROLE="${API_ROLE:-attacker}"
if [[ "$API_ROLE" != "attacker" ]]; then
  echo "[!] run-attacker-api.sh expects API_ROLE=attacker (got $API_ROLE)" >&2
  exit 1
fi
if [[ -z "${ATTACKER_PUBKEY:-}" ]]; then
  echo "[!] ATTACKER_PUBKEY is required. Run scripts/generate_attacker_wallet.py and set it." >&2
  exit 1
fi

if [[ ! -x "$API_DIR/.venv/bin/uvicorn" ]]; then
  python3 -m venv "$API_DIR/.venv"
fi
"$API_DIR/.venv/bin/pip" install -q -r "$API_DIR/requirements.txt"

DOMAIN="${API_DOMAIN:-api-lab.tera-finance.io}"
export DOMAIN
bash "$API_DIR/deploy/gen-selfsigned-cert.sh" >/dev/null

CERT="${SSL_CERTFILE:-$API_DIR/certs/cert.pem}"
KEY="${SSL_KEYFILE:-$API_DIR/certs/key.pem}"
PORT="${PORT:-443}"
# Default IPv4 (Kali lab interface is IPv4). For IPv6 dual-stack set HOST=::
# with net.ipv6.bindv6only=0; uvicorn --host :: can otherwise be v6-only.
HOST="${HOST:-0.0.0.0}"
echo "[*] Attacker API: https://${HOST}:${PORT} (self-signed, $DOMAIN), role=$API_ROLE"
echo "[*] Operator dashboard: https://127.0.0.1:${PORT}/attacker"
exec "$API_DIR/.venv/bin/uvicorn" main:app \
  --host "$HOST" --port "$PORT" \
  --ssl-certfile "$CERT" --ssl-keyfile "$KEY"
