#!/usr/bin/env bash
# One-command LOCAL demo (no Kali, no root): wallet server + real strip proxy +
# scripted victim, all on this machine. Watch the strip in the terminal, then
# open the browser URL to see the page arrive over HTTP with a red banner.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export WALLET_DOMAIN="${WALLET_DOMAIN:-wallet.lab.test}"
export WALLET_HTTPS_PORT="${WALLET_HTTPS_PORT:-8443}"
export WALLET_HTTP_PORT="${WALLET_HTTP_PORT:-8080}"
export TARGET_HOST="$WALLET_DOMAIN"
export UPSTREAM_HOST="127.0.0.1"
export UPSTREAM_PORT="$WALLET_HTTPS_PORT"
export LISTEN_PORT="${LISTEN_PORT:-10000}"
PY="${PYTHON:-python3}"

bash "$HERE/make_certs.sh"

pids=()
cleanup() { echo; echo "[demo] stopping…"; for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM

echo "[demo] starting wallet server…"
"$PY" "$HERE/server.py" & pids+=($!)
sleep 1
echo "[demo] starting strip proxy…"
"$PY" "$HERE/strip_runner.py" & pids+=($!)
sleep 1

echo
echo "=================================================================="
echo "  OPEN IN A BROWSER:  http://127.0.0.1:$LISTEN_PORT/app"
echo "    (served THROUGH the strip proxy — arrives over HTTP, red banner)"
echo "  Compare with the real thing: https://127.0.0.1:$WALLET_HTTPS_PORT/app"
echo "    (your browser will warn about the self-signed lab cert — expected)"
echo "=================================================================="
echo
echo "[demo] running the scripted victim against the proxy:"
"$PY" "$HERE/victim.py" "http://127.0.0.1:$LISTEN_PORT/" || true

echo
echo "[demo] server + proxy still running. Ctrl-C to stop."
wait
