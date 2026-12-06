"""systemd service install/uninstall (``attack.py service``)."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

from .errors import ConfigError

UNIT_DIR = pathlib.Path("/etc/systemd/system")


def _require_linux_root() -> None:
    if sys.platform != "linux":
        raise ConfigError("systemd service installation is supported on Linux only")
    if os.geteuid() != 0:
        raise ConfigError("run service install with sudo/root")
    if shutil.which("systemctl") is None:
        raise ConfigError("systemctl not found")


def _unit_text(unit: str, python: str, flags: list[str]) -> str:
    attacker_dir = pathlib.Path(__file__).resolve().parent.parent
    extra = " ".join(flags)
    return f"""[Unit]
Description=ARP/DNS local-subnet attack ({unit})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={attacker_dir}
# Recover a journal left by a hard crash, then start a fresh attack.
ExecStartPre={python} -m attack restore {extra}
ExecStart={python} -m attack run --authorized {extra}
# The controller restores on SIGTERM itself and keeps the journal for recovery.
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
KillMode=mixed

[Install]
WantedBy=multi-user.target
"""


def install_service(unit: str, python: str | None, flags: list[str]) -> int:
    try:
        _require_linux_root()
    except ConfigError as exc:
        print(f"service install failed: {exc}", file=sys.stderr)
        return 3
    python = python or sys.executable
    target = UNIT_DIR / f"{unit}.service"
    try:
        target.write_text(_unit_text(unit, python, flags), encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"service install failed: {exc}", file=sys.stderr)
        return 3
    print(f"wrote {target}")
    print("control it with:")
    print(f"  sudo systemctl start {unit}")
    print(f"  journalctl -u {unit} -f")
    print(f"  sudo systemctl stop {unit}")
    print(f"  sudo systemctl enable {unit}   # optional, run on boot")
    return 0


def uninstall_service(unit: str) -> int:
    try:
        _require_linux_root()
        subprocess.run(["systemctl", "stop", unit], check=False)
        subprocess.run(["systemctl", "disable", unit], check=False)
        target = UNIT_DIR / f"{unit}.service"
        target.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    except (ConfigError, OSError, subprocess.SubprocessError) as exc:
        print(f"service uninstall failed: {exc}", file=sys.stderr)
        return 3
    print(f"removed {unit}.service")
    return 0
