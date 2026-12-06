"""Forwarding/NAT maintenance worker.

The forwarding and rule changes themselves are journalled by the controller;
this worker continuously verifies they are still in place (a surviving main
process is not evidence that the attack's network state is intact).
"""

from __future__ import annotations

from ..clock import Clock
from .base import WorkerHealth


class ForwardingMaintenanceWorker:
    suspendable = False

    def __init__(
        self,
        name: str,
        host,
        rules: list[tuple[str, str, str]],
        clock: Clock,
        required_forwarding: bool = False,
    ) -> None:
        self.name = name
        self.host = host
        self.rules = rules
        self._clock = clock
        self.required_forwarding = required_forwarding
        self._started = False
        self._last_check: float | None = None
        self._detail = "not started"

    def start(self) -> None:
        self._started = True
        self._last_check = self._clock.now()
        self._detail = "started"

    def stop(self, deadline_s: float) -> None:
        self._started = False
        self._detail = "stopped"

    def health(self, now: float, heartbeat_timeout_s: float) -> WorkerHealth:
        if not self._started:
            return WorkerHealth(self.name, False, False, "not started", self._last_check)
        try:
            if self.required_forwarding and self.host.get_ipv4_forwarding() != 1:
                self._detail = "IPv4 forwarding is not enabled"
                return WorkerHealth(self.name, False, True, self._detail, self._last_check)
            for table, chain, spec in self.rules:
                if spec not in self.host.list_rules(table, chain):
                    self._detail = f"attack rule missing: {table}/{chain} {spec}"
                    return WorkerHealth(self.name, False, True, self._detail, self._last_check)
        except Exception as exc:  # noqa: BLE001
            self._detail = f"host state read failed: {exc}"
            return WorkerHealth(self.name, False, True, self._detail, self._last_check)
        self._last_check = now
        self._detail = "forwarding and attack rules present"
        return WorkerHealth(self.name, True, True, self._detail, self._last_check)
