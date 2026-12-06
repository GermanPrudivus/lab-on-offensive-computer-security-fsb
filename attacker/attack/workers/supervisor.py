"""Worker supervisor: no overlapping instances, bounded shutdown."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..clock import Clock
from ..errors import WorkerError
from .base import Worker, WorkerHealth


@dataclass(frozen=True)
class StopResult:
    all_stopped: bool
    overlapping: bool
    timed_out: tuple[str, ...]
    detail: str


class Supervisor:
    def __init__(
        self,
        clock: Clock,
        factories: dict[str, Callable[[], Worker]],
        heartbeat_timeout_s: float,
        restart_stop_deadline_s: float = 5.0,
    ) -> None:
        self.clock = clock
        self.factories = dict(factories)
        self.heartbeat_timeout_s = heartbeat_timeout_s
        self.restart_stop_deadline_s = restart_stop_deadline_s
        self.instances: dict[str, Worker] = {}
        self.overlap_detected = False
        self.stop_issues: list[str] = []
        self.start_order: list[str] = []

    def _health(self, worker: Worker) -> WorkerHealth:
        return worker.health(self.clock.now(), self.heartbeat_timeout_s)

    def start(self, name: str) -> None:
        factory = self.factories.get(name)
        if factory is None:
            raise WorkerError(f"unknown worker: {name}")
        existing = self.instances.get(name)
        if existing is not None:
            health = self._health(existing)
            if health.alive:
                existing.stop(self.restart_stop_deadline_s)
                health = self._health(existing)
                if health.alive:
                    self.overlap_detected = True
                    raise WorkerError(
                        f"refusing to start {name}: previous instance is still alive"
                    )
        worker = factory()
        worker.start()
        self.instances[name] = worker
        self.start_order.append(name)

    def start_all(self, names: list[str]) -> None:
        for name in names:
            self.start(name)

    def stop(self, name: str, deadline_s: float) -> bool:
        worker = self.instances.get(name)
        if worker is None:
            return True
        worker.stop(deadline_s)
        health = self._health(worker)
        if health.alive:
            self.stop_issues.append(
                f"{name} still alive after {deadline_s:.1f}s stop deadline"
            )
            return False
        self.instances.pop(name, None)
        return True

    def stop_all(self, deadline_s: float) -> StopResult:
        started = self.clock.now()
        timed_out: list[str] = []
        all_stopped = True
        for name in list(self.instances):
            elapsed = self.clock.now() - started
            remaining = max(0.0, deadline_s - elapsed)
            if not self.stop(name, remaining):
                all_stopped = False
                timed_out.append(name)
        detail = "all workers stopped"
        if timed_out:
            detail = "workers did not stop before the deadline: " + ", ".join(timed_out)
        if self.overlap_detected:
            detail += "; overlapping worker start was refused"
        return StopResult(all_stopped, self.overlap_detected, tuple(timed_out), detail)

    def suspend(self) -> list[str]:
        suspended: list[str] = []
        for name, worker in list(self.instances.items()):
            if getattr(worker, "suspendable", True):
                self.stop(name, 5.0)
                suspended.append(name)
        return suspended

    def health(self) -> list[WorkerHealth]:
        return [self._health(worker) for worker in self.instances.values()]

    def unhealthy(self) -> list[WorkerHealth]:
        return [health for health in self.health() if not health.ok]
