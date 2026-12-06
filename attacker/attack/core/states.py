"""Attack lifecycle states."""

from __future__ import annotations

from enum import Enum


class AttackState(str, Enum):
    PREFLIGHT = "Preflight"
    IDENTIFY = "Identify"
    READY = "Ready"
    RUNNING = "Running"
    WAITING = "Waiting"
    DEGRADED = "Degraded"
    STOPPING = "Stopping"
    STOPPED = "Stopped"


TERMINAL_STATES = {AttackState.STOPPING, AttackState.STOPPED}
