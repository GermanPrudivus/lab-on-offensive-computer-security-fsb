#!/usr/bin/env bash
# Prepare the NORMAL API copy on the VPS:
#   - install nginx + certbot
#   - install the Nginx config for api-lab.tera-finance.io
#   - obtain a real Let's Encrypt cert (HTTP-01) and redirect :80 -> :443
#   - install/start the systemd service (API_ROLE=normal, uvicorn on 127.0.0.1:8000)
# Prerequisites: DNS A record api-lab.tera-finance.io -> this VPS, ports 80/443 open.
# Run as root on the VPS. Lab/devnet only.
set -euo pipefail
API_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DOMAIN="${API_DOMAIN:-api-lab.tera-finance.io}"

echo "[*] installing nginx + certbot"
apt-get update -qq
apt-get install -y -qq nginx certbot python3-certbot-nginx

if [[ ! -f "$API_DIR/.env" ]]; then
  echo "[!] $API_DIR/.env missing. Copy .env.example, set ATTACKER_PUBKEY, then re-run." >&2
  exit 1
fi

echo "[*] obtaining Let's Encrypt certificate for $DOMAIN (HTTP-01 standalone)"
# Stop nginx while standalone certbot binds :80, then install the final TLS config.
systemctl stop nginx 2>/dev/null || true
certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos \
  --register-unsafely-without-email

sed "s/api-lab.tera-finance.io/$DOMAIN/g" "$API_DIR/nginx/wallet-api.conf" \
  >/etc/nginx/sites-available/lab-simulated-api.conf
ln -sf /etc/nginx/sites-available/lab-simulated-api.conf /etc/nginx/sites-enabled/lab-simulated-api.conf
rm -f /etc/nginx/sites-enabled/default
nginx -t

bash "$API_DIR/deploy/install-service.sh"
systemctl enable --now nginx
systemctl reload nginx
echo "[+] Normal API should be live at https://$DOMAIN"
