#!/usr/bin/env bash
# Start the simulated wallet API locally (lab/devnet use only).
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-8000}"
echo "[*] Simulated API role=${API_ROLE:-normal} on http://${HOST}:${PORT}"
echo "[*] Requests logged to $(pwd)/${LOG_FILE:-requests.log}"
exec uvicorn main:app --host "$HOST" --port "$PORT"
