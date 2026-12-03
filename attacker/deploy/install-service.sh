#!/usr/bin/env bash
# Install the attacker MITM as a systemd service on the Kali lab machine.
# One `systemctl start lab-mitm` then: enable NAT/forwarding, run ARP+DNS spoof,
# auto-restart on failure, and run cleanup automatically when stopped.
#
# Lab use only. Requires attacker/lab.env filled in first.
#   cp lab.env.example lab.env && nano lab.env
#   sudo bash deploy/install-service.sh
set -euo pipefail

ATK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
UNIT=/etc/systemd/system/lab-mitm.service

if [ ! -f "$ATK_DIR/lab.env" ]; then
  echo "[!] $ATK_DIR/lab.env not found. Copy lab.env.example to lab.env and fill it in." >&2
  exit 1
fi

# Ensure scapy is available for the service.
if ! python3 -c 'import scapy' 2>/dev/null; then
  echo "[*] Installing scapy"
  pip install -q -r "$ATK_DIR/requirements.txt" 2>/dev/null \
    || apt-get install -y python3-scapy
fi

echo "[*] Attacker dir: $ATK_DIR"

cat > "$UNIT" <<EOF
[Unit]
Description=Lab MITM: NAT + ARP/DNS spoof (FSB offensive-security lab)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$ATK_DIR
EnvironmentFile=$ATK_DIR/lab.env
# Phase 3: forwarding + NAT before the spoofing starts.
ExecStartPre=/usr/bin/env bash $ATK_DIR/01_forward_nat.sh
# Phase 4+5: ARP + DNS spoof (long-running main process).
ExecStart=/usr/bin/env bash $ATK_DIR/02_run_mitm.sh
# Restore the attacker machine whenever the service stops or fails.
ExecStopPost=/usr/bin/env bash $ATK_DIR/90_cleanup.sh
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

echo "[*] Wrote $UNIT"
systemctl daemon-reload

cat <<EOF

[+] Installed. Control it with:
    start (and keep running):   sudo systemctl start lab-mitm
    watch it live:              journalctl -u lab-mitm -f
    stop (auto-runs cleanup):   sudo systemctl stop lab-mitm
    run on boot too:            sudo systemctl enable lab-mitm

    NOTE: this is an active attack on the lab network. Prefer start/stop over
    enable-on-boot unless you want it live every boot. Stopping always restores
    forwarding/NAT via 90_cleanup.sh; mitm.py restores the target ARP table.
EOF
