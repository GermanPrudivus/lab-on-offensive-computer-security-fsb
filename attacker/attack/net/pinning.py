"""Resolve and pin one local network, or report why it is unsafe to proceed."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass
from enum import Enum

from ..config import NetworkConfig
from ..util import format_set, parse_subnet
from .probe import NetworkProbe, NetworkSnapshot


class NetworkStatus(str, Enum):
    PINNED = "pinned"
    AMBIGUOUS = "ambiguous"
    NONE = "none"
    MISMATCH = "mismatch"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class NetworkResolution:
    status: NetworkStatus
    snapshot: NetworkSnapshot | None
    reason: str
    candidates: tuple[NetworkSnapshot, ...] = ()

    @property
    def pinned(self) -> bool:
        return self.status is NetworkStatus.PINNED and self.snapshot is not None


class NetworkResolver:
    """Resolve the configured interface/network, or report ambiguity/mismatch."""

    def __init__(self, probe: NetworkProbe, config: NetworkConfig) -> None:
        self.probe = probe
        self.config = config

    def resolve(self) -> NetworkResolution:
        try:
            candidates = self.probe.collect()
        except (RuntimeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            return NetworkResolution(NetworkStatus.UNKNOWN, None, f"probe failed: {exc}")

        if not candidates:
            return NetworkResolution(
                NetworkStatus.NONE, None, "no IPv4 default route with a usable interface"
            )

        if self.config.interface:
            selected = [c for c in candidates if c.interface == self.config.interface]
            if not selected:
                return NetworkResolution(
                    NetworkStatus.MISMATCH,
                    None,
                    f"configured interface {self.config.interface!r} is not the active "
                    f"default-route interface ({format_set(sorted({c.interface for c in candidates}))})",
                    tuple(candidates),
                )
        else:
            selected = list(candidates)
            if len({(c.interface, c.gateway) for c in selected}) > 1:
                return NetworkResolution(
                    NetworkStatus.AMBIGUOUS,
                    None,
                    "multiple IPv4 default routes/interfaces: "
                    + "; ".join(c.describe() for c in candidates)
                    + " — select one with network.interface",
                    tuple(candidates),
                )

        if len(selected) > 1:
            return NetworkResolution(
                NetworkStatus.AMBIGUOUS,
                None,
                "multiple default routes on the selected interface: "
                + "; ".join(c.describe() for c in selected),
                tuple(selected),
            )

        snapshot = selected[0]
        if snapshot.operstate not in ("up", "unknown"):
            return NetworkResolution(
                NetworkStatus.NONE,
                None,
                f"interface {snapshot.interface} is {snapshot.operstate}",
                tuple(selected),
            )
        if snapshot.address == "0.0.0.0" or snapshot.prefixlen <= 0:
            return NetworkResolution(
                NetworkStatus.NONE, None, "selected interface has no usable IPv4 address"
            )
        if not snapshot.link_mac:
            return NetworkResolution(
                NetworkStatus.NONE, None, "selected interface has no link-layer address"
            )

        if self.config.expected_subnet:
            try:
                expected = parse_subnet(self.config.expected_subnet)
            except ValueError as exc:
                return NetworkResolution(NetworkStatus.UNKNOWN, None, f"bad expected_subnet: {exc}")
            if ipaddress.IPv4Network(snapshot.subnet) != expected:
                return NetworkResolution(
                    NetworkStatus.MISMATCH,
                    None,
                    f"active subnet {snapshot.subnet} does not match the pinned local subnet "
                    f"{expected} (interface {snapshot.interface})",
                    tuple(selected),
                )
        if self.config.expected_gateway and snapshot.gateway != self.config.expected_gateway:
            return NetworkResolution(
                NetworkStatus.MISMATCH,
                None,
                f"active gateway {snapshot.gateway} does not match the pinned gateway "
                f"{self.config.expected_gateway}",
                tuple(selected),
            )
        return NetworkResolution(NetworkStatus.PINNED, snapshot, "pinned", tuple(selected))
