#!/usr/bin/env bash
# Install the simulated API as a persistent systemd service on the lab VPS.
# Run once as root; afterwards it starts on boot and restarts if it crashes.
#   sudo bash deploy/install-service.sh
set -euo pipefail

API_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SVC_USER="${SVC_USER:-$(logname 2>/dev/null || echo root)}"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
UNIT=/etc/systemd/system/lab-simulated-api.service

echo "[*] API dir : $API_DIR"
echo "[*] user    : $SVC_USER"
echo "[*] listen  : $HOST:$PORT"

# Build the venv as the service user so uvicorn exists at a fixed path.
if [ ! -x "$API_DIR/.venv/bin/uvicorn" ]; then
  echo "[*] Creating venv + installing deps"
  sudo -u "$SVC_USER" python3 -m venv "$API_DIR/.venv"
  sudo -u "$SVC_USER" "$API_DIR/.venv/bin/pip" install -q -r "$API_DIR/requirements.txt"
fi

cat > "$UNIT" <<EOF
[Unit]
Description=Lab Simulated Wallet API (FSB offensive-security lab)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SVC_USER
WorkingDirectory=$API_DIR
ExecStart=$API_DIR/.venv/bin/uvicorn main:app --host $HOST --port $PORT
Restart=always
RestartSec=2
# lab hardening
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

echo "[*] Wrote $UNIT"
systemctl daemon-reload
systemctl enable --now lab-simulated-api.service
systemctl --no-pager --full status lab-simulated-api.service | head -n 12 || true

cat <<EOF

[+] Done. The API now runs on boot and auto-restarts.
    logs:    journalctl -u lab-simulated-api -f
    stop:    sudo systemctl stop lab-simulated-api
    disable: sudo systemctl disable --now lab-simulated-api
    Put Nginx (nginx/wallet-api.conf) in front for :80/:443 + lab TLS.
EOF
