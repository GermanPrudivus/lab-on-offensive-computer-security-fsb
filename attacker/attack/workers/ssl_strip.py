"""Supervised SSL-strip worker.

A thin lifecycle wrapper around ``run_strip_proxy`` -- same shape as
``ArpDnsWorker`` so the supervisor treats it identically (heartbeat, bounded
stop, exception capture). Suspendable, like the ARP/DNS worker.
"""

from __future__ import annotations

import threading
from typing import Callable

from ..clock import Clock
from .base import ThreadedWorker
from .strip_engine import StripEvent, StripParams, run_strip_proxy


class SslStripWorker(ThreadedWorker):
    def __init__(
        self,
        params: StripParams,
        clock: Clock,
        on_strip: Callable[[StripEvent], None] | None = None,
        name: str = "ssl_strip",
    ) -> None:
        def runner(stop_event: threading.Event, heartbeat: Callable[[], None]) -> None:
            run_strip_proxy(
                params, stop_event, heartbeat, on_strip=on_strip, clock=clock
            )

        super().__init__(name, runner, clock=clock, suspendable=True)
        self.params = params
