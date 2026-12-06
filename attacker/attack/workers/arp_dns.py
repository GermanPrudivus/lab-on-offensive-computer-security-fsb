"""Supervised multi-target ARP + DNS worker."""

from __future__ import annotations

import threading

from ..clock import Clock
from ..observe import PacketObservation
from .base import ThreadedWorker
from .scapy_engine import ArpDnsParams, run_arp_dns_attack


class ArpDnsWorker(ThreadedWorker):
    def __init__(
        self,
        params: ArpDnsParams,
        clock: Clock,
        on_observation=None,
        name: str = "arp_dns",
    ) -> None:
        def runner(stop_event: threading.Event, heartbeat) -> None:
            run_arp_dns_attack(
                params,
                stop_event,
                heartbeat,
                on_observation=on_observation,
                clock=clock,
            )

        super().__init__(name, runner, clock=clock, suspendable=True)
        self.params = params
