"""Shared fixtures for the arp-attack tests (stdlib unittest only)."""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from io import StringIO
from typing import Any

from attack.clock import FakeClock
from attack.config import (
    DiscoveryConfig,
    LabConfig,
    LimitsConfig,
    NetworkConfig,
    PathsConfig,
    AttackConfig,
    default_settings,
)
from attack.core import AttackController
from attack.net import (
    DiscoveredDevice,
    DiscoveryResult,
    NetworkSnapshot,
    StaticNetworkProbe,
)
from attack.observe import PacketObservation
from attack.state import FakeLock, GatewayRestore, HostSnapshot, rule_key
from attack.ui import Reporter
from attack.workers import WorkerHealth

ENROLLED_MAC = "02:00:00:00:00:01"
PHONE_IP = "192.168.48.50"
OTHER_MAC = "02:00:00:00:00:02"
GATEWAY_MAC = "02:00:00:00:00:fe"
ATTACKER_MAC = "02:00:00:00:00:aa"
IFACE = "wlan0"
GATEWAY = "192.168.48.1"
STATE_DIR = "/tmp/arp-attack-tests"


def snapshot(
    *,
    interface: str = IFACE,
    address: str = "192.168.48.10",
    prefixlen: int = 22,
    gateway: str = GATEWAY,
    mac: str = ATTACKER_MAC,
    ipv6_address: str = "",
    ifindex: int = 3,
    metric: int = 600,
    operstate: str = "up",
) -> NetworkSnapshot:
    subnet = str(ipaddress.IPv4Network(f"{address}/{prefixlen}", strict=False))
    return NetworkSnapshot(
        interface=interface,
        ifindex=ifindex,
        address=address,
        prefixlen=prefixlen,
        subnet=subnet,
        gateway=gateway,
        link_mac=mac,
        ipv6_address=ipv6_address,
        route_metric=metric,
        operstate=operstate,
    )


def device(
    ip: str,
    *,
    mac: str = OTHER_MAC,
    observed_at: float = 1_700_000_000.0,
    source: str = "arp-scan",
) -> DiscoveredDevice:
    return DiscoveredDevice(ip=ip, mac=mac, source=source, observed_at=observed_at)


def discovery(
    devices: tuple[DiscoveredDevice, ...] = (),
    *,
    source: str = "arp-scan",
    scanned_at: float = 1_700_000_000.0,
    error: str | None = None,
    note: str | None = None,
) -> DiscoveryResult:
    return DiscoveryResult(devices, source, scanned_at, error, note)


def config(
    state_dir: str = STATE_DIR,
    *,
    dry_run: bool = False,
    workers: tuple[str, ...] = ("forwarding", "arp_dns"),
    domain: str = "api-lab.tera-finance.io",
    vps_ip: str = "203.0.113.10",
    enable_nat: bool = True,
    recovery_budget: int = 2,
    revalidate_interval_s: float = 15.0,
    expected_subnet: str | None = "192.168.48.0/22",
    interface: str | None = IFACE,
    scan_interval_s: float = 30.0,
    max_targets: int = 16,
    discovery_retry_budget: int = 3,
    max_scan_hosts: int = 4096,
) -> AttackConfig:
    base = default_settings()
    return replace(
        base,
        dry_run=dry_run,
        workers=workers,
        network=NetworkConfig(
            interface=interface,
            expected_subnet=expected_subnet,
            expected_gateway=GATEWAY,
            revalidate_interval_s=revalidate_interval_s,
        ),
        discovery=DiscoveryConfig(
            scan_interval_s=scan_interval_s,
            timeout_s=2,
            max_targets=max_targets,
            max_scan_hosts=max_scan_hosts,
            retry_budget=discovery_retry_budget,
        ),
        lab=LabConfig(domain=domain, vps_ip=vps_ip, enable_nat=enable_nat),
        limits=replace(
            LimitsConfig(),
            shutdown_deadline_s=3,
            worker_heartbeat_timeout_s=10,
            recovery_budget=recovery_budget,
            observation_window_s=60,
            observation_retention_s=300,
            observation_max_records=50,
            correlation_window_s=2,
            summary_interval_s=1000,
            status_interval_s=1,
        ),
        paths=PathsConfig(state_dir=state_dir),
    )


def observation(
    ts: float,
    *,
    src_ip: str = PHONE_IP,
    dst_ip: str = "198.51.100.20",
    src_mac: str = ENROLLED_MAC,
    dst_mac: str = ATTACKER_MAC,
    forwarded: bool = False,
    interface: str = IFACE,
    sport: int = 40000,
    dport: int = 443,
    proto: str = "tcp",
) -> PacketObservation:
    return PacketObservation(
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_mac=src_mac,
        dst_mac=dst_mac,
        interface=interface,
        proto=proto,
        sport=sport,
        dport=dport,
        length=120,
        forwarded=forwarded,
    )


class FakeHost:
    def __init__(
        self,
        forwarding: int = 0,
        rules: dict[tuple[str, str], list[str]] | None = None,
    ) -> None:
        self.forwarding = forwarding
        self.rules = {
            key: [rule_key(spec) for spec in value] for key, value in (rules or {}).items()
        }
        self.mutations: list[tuple[str, Any]] = []
        self.fail_add = False
        self.fail_delete = False
        self.connectivity: bool | None = False
        self.gateway_restores: list[tuple[str, str, str, str]] = []

    def snapshot(self) -> HostSnapshot:
        return HostSnapshot(
            ipv4_forwarding=self.forwarding,
            rules={key: tuple(value) for key, value in self.rules.items()},
            captured_at=0.0,
        )

    def get_ipv4_forwarding(self) -> int:
        return self.forwarding

    def set_ipv4_forwarding(self, value: int) -> None:
        self.mutations.append(("set_forwarding", value))
        self.forwarding = value

    def list_rules(self, table: str, chain: str) -> tuple[str, ...]:
        return tuple(self.rules.get((table, chain), []))

    def add_rule(self, table: str, chain: str, spec: str) -> None:
        if self.fail_add:
            raise OSError("injected add failure")
        self.mutations.append(("add_rule", (table, chain, spec)))
        self.rules.setdefault((table, chain), []).append(rule_key(spec))

    def delete_rule(self, table: str, chain: str, spec: str) -> None:
        if self.fail_delete:
            raise OSError("injected delete failure")
        self.mutations.append(("delete_rule", (table, chain, spec)))
        rules = self.rules.get((table, chain), [])
        if rule_key(spec) in rules:
            rules.remove(rule_key(spec))

    def restore_phone_gateway(
        self, phone_ip: str, phone_mac: str, gateway_ip: str, interface: str
    ) -> GatewayRestore:
        self.gateway_restores.append((phone_ip, phone_mac, gateway_ip, interface))
        return GatewayRestore(True, "sent corrected mapping")

    def probe_connectivity(self, phone_ip: str, timeout_s: float) -> bool | None:
        return self.connectivity


class FakeWorker:
    suspendable = True

    def __init__(
        self,
        name: str,
        clock: FakeClock,
        *,
        ignore_stop: bool = False,
        fail_start: bool = False,
    ) -> None:
        self.name = name
        self.clock = clock
        self.alive = False
        self.starts = 0
        self.stops = 0
        self.ignore_stop = ignore_stop
        self.fail_start = fail_start
        self.exception: str | None = None

    def start(self) -> None:
        if self.fail_start:
            raise RuntimeError("injected start failure")
        if self.alive:
            raise RuntimeError("worker already alive")
        self.alive = True
        self.starts += 1

    def stop(self, deadline_s: float) -> None:
        self.stops += 1
        if not self.ignore_stop:
            self.alive = False

    def crash(self, reason: str = "injected crash") -> None:
        self.alive = False
        self.exception = reason

    def fail_health(self, reason: str = "injected unhealthy") -> None:
        self.exception = reason

    def health(self, now: float, heartbeat_timeout_s: float) -> WorkerHealth:
        if self.exception:
            return WorkerHealth(self.name, False, self.alive, self.exception, now, self.exception)
        if not self.alive:
            return WorkerHealth(self.name, False, False, "not alive", now)
        return WorkerHealth(self.name, True, True, "healthy", now)


class FakeFactory:
    def __init__(
        self,
        clock: FakeClock,
        name: str,
        *,
        ignore_stop: bool = False,
        fail_start: bool = False,
        suspendable: bool | None = None,
    ) -> None:
        self.clock = clock
        self.name = name
        self.ignore_stop = ignore_stop
        self.fail_start = fail_start
        self.suspendable = name != "forwarding" if suspendable is None else suspendable
        self.created: list[FakeWorker] = []

    def __call__(self) -> FakeWorker:
        worker = FakeWorker(
            self.name, self.clock, ignore_stop=self.ignore_stop, fail_start=self.fail_start
        )
        worker.suspendable = self.suspendable
        self.created.append(worker)
        return worker

    @property
    def latest(self) -> FakeWorker:
        return self.created[-1]


class Harness:
    """A controller wired to fakes, driven by a controlled clock."""

    name = "scripted"

    def __init__(
        self,
        state_dir: str,
        *,
        cfg: AttackConfig | None = None,
        probe_candidates: list[NetworkSnapshot] | None = None,
        probe_error: str | None = None,
        discovery_results: list[DiscoveryResult] | None = None,
        host: FakeHost | None = None,
        factories: dict[str, FakeFactory] | None = None,
        lock_fail: bool = False,
    ) -> None:
        self.clock = FakeClock()
        self.cfg = cfg or config(state_dir)
        self.stream = StringIO()
        self.reporter = Reporter(self.clock, "test-attack", 1000, stream=self.stream)
        self.host = host or FakeHost()
        self.probe = StaticNetworkProbe(
            probe_candidates if probe_candidates is not None else [snapshot()],
            error=probe_error,
        )
        self.discovery_results = discovery_results or [
            discovery(
                (device(PHONE_IP, mac=ENROLLED_MAC, observed_at=self.clock.now()),)
            )
        ]
        self._discovery_index = 0
        self.lock = FakeLock(fail=lock_fail)
        if factories is None:
            factories = {
                "forwarding": FakeFactory(self.clock, "forwarding"),
                "arp_dns": FakeFactory(self.clock, "arp_dns"),
            }
        self.factories = factories
        self.controller = AttackController(
            config=self.cfg,
            clock=self.clock,
            network_probe=self.probe,
            host=self.host,
            reporter=self.reporter,
            lock=self.lock,
            run_id="test-attack",
            dependency_check=lambda _config, _dry: None,
            worker_factories=dict(factories),
            discovery=self,
        )

    # DeviceDiscovery protocol: scripted results, last one repeats.
    def scan(self, snapshot: NetworkSnapshot, timeout_s: float) -> DiscoveryResult:
        index = min(self._discovery_index, len(self.discovery_results) - 1)
        self._discovery_index += 1
        return self.discovery_results[index]

    def script_discovery(self, *results: DiscoveryResult) -> None:
        self.discovery_results = list(results)
        self._discovery_index = 0

    def tick(self, advance: float = 6.0):
        self.clock.advance(advance)
        return self.controller.tick()

    def to_running(self) -> AttackController:
        self.controller.start()
        assert self.controller.state.value == "Identify", self.controller.state
        self.tick()
        assert self.controller.state.value == "Ready", self.controller.state
        self.tick()
        assert self.controller.state.value == "Running", (
            self.controller.state,
            self.stream.getvalue(),
        )
        return self.controller

    def output(self) -> str:
        return self.stream.getvalue()
