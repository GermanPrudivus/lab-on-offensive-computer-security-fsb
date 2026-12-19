#!/usr/bin/env bash
# Best-effort flush of an Android phone's DNS cache over adb (optional helper).
# The demo also works with TTL 30-60s + toggling Wi-Fi/airplane mode/restarting
# the app. iOS has no adb equivalent; use airplane mode/app restart there.
set -euo pipefail
ADB="${ADB:-adb}"
if ! command -v "$ADB" >/dev/null 2>&1; then
  echo "[!] adb not found in PATH." >&2
  echo "    Manual alternative: toggle airplane mode / Wi-Fi off-on, restart the app." >&2
  exit 1
fi
if ! "$ADB" get-state >/dev/null 2>&1; then
  echo "[!] no adb device connected/authorized." >&2
  exit 1
fi
echo "[*] Trying Android resolver flushes via adb…"
ok=0
if "$ADB" shell cmd netd resolver flush >/dev/null 2>&1; then
  echo "[+] cmd netd resolver flush"
  ok=1
fi
if "$ADB" shell ndc resolver flushdefaultif >/dev/null 2>&1; then
  echo "[+] ndc resolver flushdefaultif"
  ok=1
fi
if "$ADB" shell cmd netd resolver flushif >/dev/null 2>&1; then
  echo "[+] cmd netd resolver flushif"
  ok=1
fi
if [[ "$ok" -eq 0 ]]; then
  echo "[!] adb resolver flush commands were rejected (non-root/ROM restrictions)." >&2
  echo "    Manual alternative: toggle airplane mode / Wi-Fi off-on, restart the app." >&2
  exit 1
fi
echo "[*] Done. Wait for the low-TTL normal record to expire or restart the app before the attack."
