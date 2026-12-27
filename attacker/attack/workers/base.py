"""Worker contract, health model, and threaded runner."""

from __future__ import annotations

import threading
import traceback
from dataclasses import dataclass
from typing import Callable, Protocol

from ..clock import Clock
from ..errors import WorkerError


@dataclass(frozen=True)
class WorkerHealth:
    name: str
    ok: bool
    alive: bool
    detail: str
    last_heartbeat: float | None = None
    exception: str | None = None


class Worker(Protocol):
    name: str
    suspendable: bool

    def start(self) -> None: ...

    def stop(self, deadline_s: float) -> None: ...

    def health(self, now: float, heartbeat_timeout_s: float) -> WorkerHealth: ...


class ThreadedWorker:
    """Non-blocking worker body with heartbeat and exception capture."""

    def __init__(
        self,
        name: str,
        runner: Callable[[threading.Event, Callable[[], None]], None],
        *,
        clock: Clock,
        suspendable: bool = True,
    ) -> None:
        self.name = name
        self.suspendable = suspendable
        self._clock = clock
        self._runner = runner
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._last_heartbeat: float | None = None
        self._exception: str | None = None
        self._finished = False
        self._stop_timed_out = False

    def _beat(self) -> None:
        with self._lock:
            self._last_heartbeat = self._clock.now()

    def _target(self) -> None:
        try:
            self._runner(self._stop, self._beat)
        except BaseException:  # noqa: BLE001 - propagate to the controller
            self._exception = traceback.format_exc(limit=4)
        finally:
            self._finished = True
            self._beat()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            raise WorkerError(f"worker {self.name} already running")
        self._stop.clear()
        self._exception = None
        self._finished = False
        self._stop_timed_out = False
        self._beat()
        self._thread = threading.Thread(
            target=self._target, name=f"attack-{self.name}", daemon=True
        )
        self._thread.start()

    def stop(self, deadline_s: float) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(max(0.0, deadline_s))
            self._stop_timed_out = thread.is_alive()

    def health(self, now: float, heartbeat_timeout_s: float) -> WorkerHealth:
        thread = self._thread
        alive = bool(thread and thread.is_alive())
        if self._exception:
            last_line = self._exception.strip().splitlines()[-1]
            return WorkerHealth(
                self.name,
                ok=False,
                alive=alive,
                detail=f"worker raised an exception: {last_line}",
                last_heartbeat=self._last_heartbeat,
                exception=last_line,
            )
        if thread is None:
            return WorkerHealth(self.name, False, False, "not started")
        if self._finished and not alive:
            return WorkerHealth(
                self.name, False, False, "worker exited without an error", self._last_heartbeat
            )
        if not alive:
            return WorkerHealth(self.name, False, False, "worker thread is not alive")
        if self._last_heartbeat is None:
            return WorkerHealth(self.name, False, True, "no heartbeat yet")
        age = max(0.0, now - self._last_heartbeat)
        if age > heartbeat_timeout_s:
            return WorkerHealth(
                self.name,
                ok=False,
                alive=True,
                detail=f"heartbeat missed ({age:.1f}s > {heartbeat_timeout_s:.1f}s)",
                last_heartbeat=self._last_heartbeat,
            )
        return WorkerHealth(
            self.name,
            ok=True,
            alive=True,
            detail=f"healthy, heartbeat {age:.1f}s old",
            last_heartbeat=self._last_heartbeat,
        )
