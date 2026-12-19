#!/usr/bin/env bash
# Install the normal simulated API as a persistent systemd service on the VPS.
# Run once as root; afterwards it starts on boot and restarts if it crashes.
#   sudo bash deploy/install-service.sh
set -euo pipefail
API_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SVC_USER="${SVC_USER:-$(logname 2>/dev/null || echo root)}"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8000}"
UNIT=/etc/systemd/system/lab-simulated-api.service
STATE_DIR="${STATE_DIR:-/var/lib/lab-simulated-api}"

echo "[*] API dir : $API_DIR"
echo "[*] user    : $SVC_USER"
echo "[*] listen  : $HOST:$PORT"
echo "[*] state   : $STATE_DIR"

if [ ! -x "$API_DIR/.venv/bin/uvicorn" ]; then
  echo "[*] Creating venv"
  sudo -u "$SVC_USER" python3 -m venv "$API_DIR/.venv"
fi
echo "[*] Installing/updating Python deps"
sudo -u "$SVC_USER" "$API_DIR/.venv/bin/pip" install -q -r "$API_DIR/requirements.txt"

sudo install -d -o "$SVC_USER" -m 700 "$STATE_DIR"

cat > "$UNIT" <<EOF
[Unit]
Description=Lab Simulated Wallet API (Solana devnet, FSB offensive-security lab)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SVC_USER
WorkingDirectory=$API_DIR
EnvironmentFile=-$API_DIR/.env
Environment=API_ROLE=normal
Environment=LOG_FILE=$STATE_DIR/requests.log
Environment=ATTACKER_EVENTS_FILE=$STATE_DIR/attacker-events.log
ExecStart=$API_DIR/.venv/bin/uvicorn main:app --host $HOST --port $PORT
Restart=always
RestartSec=2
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

[+] Done. Normal API runs on boot and auto-restarts.
    logs:    journalctl -u lab-simulated-api -f
    stop:    sudo systemctl stop lab-simulated-api
    disable: sudo systemctl disable --now lab-simulated-api
    Nginx/TLS: sudo bash deploy/setup-normal-vps.sh
EOF
