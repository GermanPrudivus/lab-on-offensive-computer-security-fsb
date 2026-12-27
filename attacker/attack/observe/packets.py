"""Packet-metadata observation and forwarding evidence.

Only observed packet metadata attributable to a discovered target contributes to
a forwarding verdict. The tool's own traffic (its addresses/MACs) and unrelated
packets are excluded. Silence means "idle/unverified", not success or failure.
Observations describe the path during the observation window only: they do not
prove the phone's ARP cache contents, all-traffic coverage, or wallet signing.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum

from ..util import normalize_mac


@dataclass(frozen=True)
class PacketObservation:
    ts: float
    src_ip: str
    dst_ip: str
    src_mac: str = ""
    dst_mac: str = ""
    interface: str = ""
    proto: str = "ip"
    sport: int = 0
    dport: int = 0
    length: int = 0
    forwarded: bool = False
    kind: str = "other"

    @property
    def flow_key(self) -> str:
        return (
            f"{self.src_ip}:{self.sport}->{self.dst_ip}:{self.dport}/{self.proto.lower()}"
        )


class ForwardingVerdictStatus(str, Enum):
    FORWARDING = "forwarding_observed"
    IDLE = "idle_unverified"
    DEGRADED = "degraded"


@dataclass(frozen=True)
class ForwardingVerdict:
    status: ForwardingVerdictStatus
    detail: str
    last_seen_age_s: float | None
    inbound_count: int
    forwarded_count: int


class ObservationStore:
    """Bounded, retained packet metadata. No packet bodies are stored."""

    def __init__(
        self,
        own_ips: set[str],
        own_macs: set[str],
        max_records: int,
        retention_s: float,
        window_s: float,
        correlation_window_s: float,
        intercept_dns: bool = True,
        intercept_http: bool = True,
    ) -> None:
        self.own_ips = {ip.strip() for ip in own_ips if ip}
        self.own_macs = {normalize_mac(mac) for mac in own_macs if mac}
        self.max_records = max_records
        self.retention_s = retention_s
        self.window_s = window_s
        self.correlation_window_s = correlation_window_s
        self.intercept_dns = intercept_dns
        self.intercept_http = intercept_http
        self._records: deque[PacketObservation] = deque(maxlen=max_records)
        self.excluded = 0
        self.intercepted = 0

    def __len__(self) -> int:
        return len(self._records)

    def clear(self) -> None:
        self._records.clear()

    def observe(self, observation: PacketObservation, target_ips: set[str]) -> bool:
        """Store an observation. Returns False when it is excluded/irrelevant."""
        self._prune(observation.ts)
        if self._is_maintenance(observation, target_ips):
            self.excluded += 1
            return False
        if self._is_intercepted(observation):
            # DNS spoofing and HTTP SSL-strip interception are intentional
            # on-path actions, not forwarding failures.
            self.intercepted += 1
            return False
        if not target_ips:
            kind = "other"
        elif observation.src_ip in target_ips:
            kind = "phone-inbound"
        elif observation.dst_ip in target_ips:
            kind = "phone-return"
        else:
            kind = "other"
        stored = PacketObservation(**{**observation.__dict__, "kind": kind})
        self._records.append(stored)
        return True

    def _is_intercepted(self, observation: PacketObservation) -> bool:
        proto = observation.proto.lower()
        if self.intercept_dns and proto in ("udp", "tcp") and observation.dport == 53:
            return True  # DNS query answered by the spoofer
        if self.intercept_http and proto == "tcp" and observation.dport == 80:
            return True  # HTTP redirected to the SSL-strip proxy
        return False

    def _is_maintenance(
        self, observation: PacketObservation, target_ips: set[str]
    ) -> bool:
        if observation.src_ip in self.own_ips or observation.dst_ip in self.own_ips:
            return True
        try:
            src_mac = normalize_mac(observation.src_mac) if observation.src_mac else ""
            dst_mac = normalize_mac(observation.dst_mac) if observation.dst_mac else ""
        except ValueError:
            src_mac = dst_mac = ""
        if src_mac in self.own_macs or dst_mac in self.own_macs:
            # A forwarded copy carries the phone's IP source with our MAC as the
            # Ethernet source; that is client traffic, not our maintenance traffic.
            if observation.src_ip in target_ips:
                return False
            return True
        return False

    def _prune(self, now: float) -> None:
        while self._records and now - self._records[0].ts > self.retention_s:
            self._records.popleft()

    def verdict(
        self,
        now: float,
        target_ip: str,
        expected_interface: str,
    ) -> ForwardingVerdict:
        self._prune(now)
        recent = [record for record in self._records if now - record.ts <= self.window_s]
        inbound = [
            record for record in recent if record.kind == "phone-inbound" and record.ts <= now
        ]
        forwarded = [
            record
            for record in recent
            if record.src_ip == target_ip and record.forwarded and record.ts <= now
        ]

        last_seen = max((record.ts for record in inbound), default=None)
        last_seen_age = None if last_seen is None else max(0.0, now - last_seen)

        if inbound:
            inbound_flows = {record.flow_key for record in inbound}
            settled = [
                record
                for record in inbound
                if now - record.ts >= self.correlation_window_s
            ]
            correlated = [
                record
                for record in forwarded
                if record.flow_key in inbound_flows
                and any(
                    0 <= record.ts - source.ts <= self.correlation_window_s
                    for source in inbound
                    if source.flow_key == record.flow_key
                )
            ]
            wrong_iface = [
                record
                for record in forwarded
                if expected_interface and record.interface and record.interface != expected_interface
            ]
            if wrong_iface:
                return ForwardingVerdict(
                    ForwardingVerdictStatus.DEGRADED,
                    f"forwarded phone traffic on unexpected interface "
                    f"{wrong_iface[0].interface}, expected {expected_interface}",
                    last_seen_age,
                    len(inbound),
                    len(forwarded),
                )
            if correlated:
                return ForwardingVerdict(
                    ForwardingVerdictStatus.FORWARDING,
                    f"{len(correlated)} correlated forwarded flow(s) "
                    f"for {len(inbound)} inbound phone packet(s)",
                    last_seen_age,
                    len(inbound),
                    len(correlated),
                )
            if not settled:
                return ForwardingVerdict(
                    ForwardingVerdictStatus.IDLE,
                    f"{len(inbound)} inbound phone packet(s) awaiting a forwarded copy "
                    f"(correlation window {self.correlation_window_s:.1f}s)",
                    last_seen_age,
                    len(inbound),
                    len(forwarded),
                )
            return ForwardingVerdict(
                ForwardingVerdictStatus.DEGRADED,
                f"{len(settled)} inbound phone packet(s) older than the correlation "
                f"window were not forwarded on the expected path",
                last_seen_age,
                len(inbound),
                len(forwarded),
            )

        return ForwardingVerdict(
            ForwardingVerdictStatus.IDLE,
            "no qualifying phone traffic in the observation window; "
            "silence does not establish success or failure",
            None,
            0,
            0,
        )


def aggregate_verdicts(verdicts: list[ForwardingVerdict]) -> ForwardingVerdict:
    """One attack-level verdict from per-target verdicts."""
    if not verdicts:
        return ForwardingVerdict(
            ForwardingVerdictStatus.IDLE,
            "no resolved targets; forwarding unverified",
            None,
            0,
            0,
        )
    forwarding = [v for v in verdicts if v.status is ForwardingVerdictStatus.FORWARDING]
    degraded = [v for v in verdicts if v.status is ForwardingVerdictStatus.DEGRADED]
    ages = [v.last_seen_age_s for v in verdicts if v.last_seen_age_s is not None]
    last_age = min(ages) if ages else None
    inbound = sum(v.inbound_count for v in verdicts)
    forwarded = sum(v.forwarded_count for v in verdicts)
    if forwarding:
        return ForwardingVerdict(
            ForwardingVerdictStatus.FORWARDING,
            f"forwarding observed for {len(forwarding)}/{len(verdicts)} target(s)",
            last_age,
            inbound,
            forwarded,
        )
    if degraded:
        return ForwardingVerdict(
            ForwardingVerdictStatus.DEGRADED,
            "; ".join(v.detail for v in degraded),
            last_age,
            inbound,
            forwarded,
        )
    return ForwardingVerdict(
        ForwardingVerdictStatus.IDLE,
        "; ".join(v.detail for v in verdicts),
        last_age,
        inbound,
        forwarded,
    )
