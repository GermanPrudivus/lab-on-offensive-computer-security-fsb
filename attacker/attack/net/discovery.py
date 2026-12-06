"""Device discovery on the pinned local local network.

Discovery enumerates IPv4 neighbors on the pinned local subnet only: never
public/internet addresses, never another interface, never IPv6. MACs are the
only identity used — no OS/vendor fingerprinting. The operator must pass the
explicit ``--authorized`` CLI confirmation before anything is poisoned.

Primary method is an ARP scan (scapy); a read-only neighbor-table adapter is a
fallback for hosts without scapy. No packet bodies are captured or stored.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Protocol

from ..clock import Clock
from ..config import DiscoveryConfig
from ..util import normalize_mac
from .probe import NetworkSnapshot


@dataclass(frozen=True)
class DiscoveredDevice:
    ip: str
    mac: str
    source: str
    observed_at: float

    def describe(self) -> str:
        return f"{self.ip} mac={self.mac} source={self.source}"


@dataclass(frozen=True)
class DiscoveryResult:
    devices: tuple[DiscoveredDevice, ...]
    source: str
    scanned_at: float
    error: str | None = None
    note: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class DeviceDiscovery(Protocol):
    name: str

    def scan(self, snapshot: NetworkSnapshot, timeout_s: float) -> DiscoveryResult: ...


def filter_devices(
    devices: list[DiscoveredDevice],
    snapshot: NetworkSnapshot,
    config: DiscoveryConfig,
) -> list[DiscoveredDevice]:
    """Keep one fresh, usable association per IP on the pinned subnet."""
    network = ipaddress.IPv4Network(snapshot.subnet)
    excluded_ips = {
        snapshot.gateway,
        snapshot.address,
        str(network.network_address),
        str(network.broadcast_address),
    }
    subnet = network
    selected: dict[str, DiscoveredDevice] = {}
    for device in devices:
        try:
            ip = ipaddress.IPv4Address(device.ip)
            mac = normalize_mac(device.mac)
        except ValueError:
            continue
        if ip not in subnet:
            continue
        if device.ip in excluded_ips:
            continue
        if mac == snapshot.link_mac.lower():
            continue
        if device.ip == snapshot.address:
            continue
        previous = selected.get(device.ip)
        if previous is None or device.observed_at > previous.observed_at:
            selected[device.ip] = device
    ordered = sorted(selected.values(), key=lambda d: ipaddress.IPv4Address(d.ip))
    return ordered[: config.max_targets]


class ArpScanDiscovery:
    """Active ARP scan of the pinned subnet (scapy, no host fingerprinting)."""

    name = "arp-scan"

    def __init__(self, clock: Clock, max_scan_hosts: int = 4096) -> None:
        self.clock = clock
        self.max_scan_hosts = max_scan_hosts

    def scan(self, snapshot: NetworkSnapshot, timeout_s: float) -> DiscoveryResult:
        scanned_at = self.clock.now()
        network = ipaddress.IPv4Network(snapshot.subnet)
        if network.num_addresses > self.max_scan_hosts:
            return DiscoveryResult(
                (),
                self.name,
                scanned_at,
                f"subnet {network} has {network.num_addresses} addresses, above "
                f"max_scan_hosts={self.max_scan_hosts}; narrow network.expected_subnet",
            )
        try:
            from scapy.all import ARP, Ether, conf, srp  # type: ignore
        except ImportError as exc:
            return DiscoveryResult((), self.name, scanned_at, f"scapy unavailable: {exc}")
        conf.verb = 0
        probe = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=snapshot.subnet)
        try:
            answered, _ = srp(
                probe,
                timeout=max(0.5, timeout_s),
                retry=1,
                iface=snapshot.interface,
                verbose=False,
            )
        except Exception as exc:  # noqa: BLE001 - discovery failure -> Waiting
            return DiscoveryResult((), self.name, scanned_at, f"ARP scan failed: {exc}")
        devices = [
            DiscoveredDevice(
                ip=str(reply.psrc),
                mac=str(reply.hwsrc).lower(),
                source=self.name,
                observed_at=scanned_at,
            )
            for _, reply in answered
        ]
        return DiscoveryResult(tuple(devices), self.name, scanned_at)


def read_neighbor_entries() -> tuple[str, list[tuple[str, str, str]]]:
    """Read Kali's own ARP/neighbor table. Returns (source, [(ip, mac, state)])."""
    if shutil.which("ip"):
        out = subprocess.run(
            ["ip", "-j", "neigh", "show"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
        import json

        rows = json.loads(out or "[]")
        return (
            "ip-neigh",
            [
                (row.get("dst", ""), row.get("lladdr", ""), row.get("state", ""))
                for row in rows
            ],
        )
    if shutil.which("arp"):
        out = subprocess.run(
            ["arp", "-an"], check=True, capture_output=True, text=True, timeout=5
        ).stdout
        entries: list[tuple[str, str, str]] = []
        pattern = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-f:]{17})")
        for line in out.splitlines():
            match = pattern.search(line)
            if match:
                entries.append((match.group(1), match.group(2), "reachable"))
        return "arp", entries
    raise RuntimeError("no neighbor table tool (need iproute2 or arp)")


class NeighborTableDiscovery:
    """Passive, read-only neighbor table read (Linux iproute2 or macOS arp)."""

    name = "neighbor-table"

    def __init__(self, clock: Clock) -> None:
        self.clock = clock

    def scan(self, snapshot: NetworkSnapshot, timeout_s: float) -> DiscoveryResult:
        scanned_at = self.clock.now()
        try:
            source, entries = read_neighbor_entries()
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
            return DiscoveryResult((), self.name, scanned_at, f"neighbor table failed: {exc}")
        devices = [
            DiscoveredDevice(ip=ip, mac=mac.lower(), source=source, observed_at=scanned_at)
            for ip, mac, state in entries
            if ip and mac and str(state).upper() not in ("FAILED", "INCOMPLETE")
        ]
        return DiscoveryResult(tuple(devices), self.name, scanned_at)


class SystemDiscovery:
    """ARP scan when scapy is available, else the passive neighbor table."""

    name = "auto"

    def __init__(self, clock: Clock, max_scan_hosts: int = 4096) -> None:
        self.clock = clock
        self.max_scan_hosts = max_scan_hosts

    def scan(self, snapshot: NetworkSnapshot, timeout_s: float) -> DiscoveryResult:
        result = ArpScanDiscovery(self.clock, self.max_scan_hosts).scan(
            snapshot, timeout_s
        )
        if result.ok and result.devices:
            return result
        fallback = NeighborTableDiscovery(self.clock).scan(snapshot, timeout_s)
        if fallback.ok:
            if result.error:
                fallback = DiscoveryResult(
                    fallback.devices,
                    fallback.source,
                    fallback.scanned_at,
                    note=f"{result.error}; used passive neighbor table",
                )
            return fallback
        return result if result.error else fallback


class StaticDiscovery:
    """Fixture discovery adapter for tests."""

    name = "static"

    def __init__(self, results: list[DiscoveryResult]) -> None:
        if not results:
            raise ValueError("at least one discovery result is required")
        self._results = list(results)
        self.calls = 0

    def scan(self, snapshot: NetworkSnapshot, timeout_s: float) -> DiscoveryResult:
        index = min(self.calls, len(self._results) - 1)
        self.calls += 1
        return self._results[index]


def device_from_mapping(raw: Any, source: str, now: float) -> DiscoveredDevice:
    if not isinstance(raw, dict):
        raise ValueError("device must be an object")
    return DiscoveredDevice(
        ip=str(raw["ip"]),
        mac=normalize_mac(str(raw["mac"])),
        source=str(raw.get("source", source)),
        observed_at=float(raw.get("observed_at", now)),
    )
