#!/usr/bin/env bash
# Start the simulated wallet API (lab use only).
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8000}"
echo "[*] Simulated API on http://${HOST}:${PORT}  (behind Nginx on the VPS)"
echo "[*] Requests are logged to $(pwd)/requests.log"
exec uvicorn main:app --host "$HOST" --port "$PORT"
