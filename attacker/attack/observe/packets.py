"""Packet-metadata observation and forwarding evidence.

Only observed packet metadata attributable to a discovered target contributes to
a forwarding verdict. The tool's own maintenance traffic is excluded. DNS
queries answered by the spoofer and HTTP redirected to the SSL-strip proxy are
intentionally intercepted, not forwarding failures. Local-subnet, broadcast
and multicast traffic is ignored because it never traverses the gateway.

Silence means "idle/unverified", not success or failure. Observations describe
the path during the observation window only; they do not prove the phone's ARP
cache contents, all-traffic coverage, or wallet signing.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, deque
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


def _flow_match_key(record: PacketObservation) -> tuple[str, str, int]:
    """Match a post-MASQUERADE forwarded copy to the target's inbound flow.

    SNAT changes the source IP and may remap the source port, so correlate on
    destination IP/proto/destination port (not source IP or source port).
    """
    return (record.dst_ip, record.proto.lower(), record.dport)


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
        min_unforwarded_to_degrade: int = 3,
    ) -> None:
        self.own_ips = {ip.strip() for ip in own_ips if ip}
        self.own_macs = {normalize_mac(mac) for mac in own_macs if mac}
        self.max_records = max_records
        self.retention_s = retention_s
        self.window_s = window_s
        self.correlation_window_s = correlation_window_s
        self.intercept_dns = intercept_dns
        self.intercept_http = intercept_http
        self.min_unforwarded_to_degrade = max(1, int(min_unforwarded_to_degrade))
        self.local_subnet: ipaddress.IPv4Network | None = None
        self._records: deque[PacketObservation] = deque(maxlen=max_records)
        self.excluded = 0
        self.intercepted = 0

    def __len__(self) -> int:
        return len(self._records)

    def clear(self) -> None:
        self._records.clear()

    def set_local_subnet(self, subnet: str | None) -> None:
        self.local_subnet = (
            ipaddress.IPv4Network(subnet, strict=False) if subnet else None
        )

    def observe(self, observation: PacketObservation, target_ips: set[str]) -> bool:
        """Store an observation. Returns False when it is excluded/irrelevant."""
        self._prune(observation.ts)

        if not target_ips:
            kind = "other"
        elif self._is_intercepted(observation):
            # DNS spoofing and HTTP SSL-strip interception are intentional
            # on-path actions, not forwarding failures.
            self.intercepted += 1
            return False
        elif self._nonforwardable_destination(observation):
            # Local-subnet / broadcast / multicast traffic never goes through
            # the gateway; not evidence about forwarding.
            self.excluded += 1
            return False
        elif observation.src_ip in self.own_ips:
            # A forwarded copy leaving Kali after MASQUERADE has Kali's source
            # IP. Keep it as a forwarded candidate; it only counts when it
            # matches an inbound flow from a target in verdict(). Other own
            # traffic will not correlate and is not success evidence.
            if (
                observation.dst_ip in self.own_ips
                or observation.dst_ip in target_ips
                or not observation.forwarded
            ):
                self.excluded += 1
                return False
            kind = "forwarded"
        elif observation.dst_ip in self.own_ips:
            # Traffic from targets to Kali itself (the attacker API) is not
            # expected to be forwarded.
            self.excluded += 1
            return False
        elif self._is_maintenance(observation, target_ips):
            self.excluded += 1
            return False
        elif observation.src_ip in target_ips:
            if observation.forwarded:
                kind = "forwarded"
            else:
                try:
                    dst_mac = (
                        normalize_mac(observation.dst_mac)
                        if observation.dst_mac
                        else ""
                    )
                except ValueError:
                    dst_mac = ""
                if dst_mac and dst_mac not in self.own_macs:
                    # Seen in promiscuous mode but addressed to another L2 hop
                    # (e.g. the real gateway): it bypassed our MITM path and is
                    # not an intercepted client flow.
                    self.excluded += 1
                    return False
                kind = "phone-inbound"
        else:
            # Return/other traffic is not needed for forwarding evidence.
            self.excluded += 1
            return False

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

    def _nonforwardable_destination(self, observation: PacketObservation) -> bool:
        try:
            dst = ipaddress.IPv4Address(observation.dst_ip)
        except ipaddress.AddressValueError:
            return True
        if self.local_subnet is not None and dst in self.local_subnet:
            return True
        return (
            dst.is_multicast
            or dst.is_link_local
            or dst.is_loopback
            or dst.is_unspecified
            or str(dst) == "255.255.255.255"
        )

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
            if observation.src_ip in target_ips:
                return False
            return True
        return False

    def _prune(self, now: float) -> None:
        while self._records and now - self._records[0].ts > self.retention_s:
            self._records.popleft()

    @staticmethod
    def _flow_summary(records: list[PacketObservation]) -> str:
        counts = Counter(
            f"{record.proto.lower()}/{record.dport}" for record in records
        )
        return ",".join(f"{name}:{count}" for name, count in counts.most_common(3))

    def verdict(
        self,
        now: float,
        target_ip: str,
        expected_interface: str,
    ) -> ForwardingVerdict:
        self._prune(now)
        recent = [record for record in self._records if now - record.ts <= self.window_s]
        inbound = [
            record
            for record in recent
            if record.kind == "phone-inbound"
            and record.src_ip == target_ip
            and record.ts <= now
        ]

        if inbound:
            inbound_keys = {_flow_match_key(record) for record in inbound}
            forwarded = [
                record
                for record in recent
                if record.kind == "forwarded"
                and record.forwarded
                and record.ts <= now
                and _flow_match_key(record) in inbound_keys
            ]
            last_seen = max(
                (record.ts for record in inbound + forwarded), default=None
            )
            last_seen_age = (
                None if last_seen is None else max(0.0, now - last_seen)
            )
            settled = [
                record
                for record in inbound
                if now - record.ts >= self.correlation_window_s
            ]
            correlated = [
                record
                for record in forwarded
                if any(
                    abs(record.ts - source.ts) <= self.correlation_window_s
                    for source in inbound
                    if _flow_match_key(source) == _flow_match_key(record)
                )
            ]
            wrong_iface = [
                record
                for record in forwarded
                if expected_interface
                and record.interface
                and record.interface != expected_interface
            ]
            if wrong_iface:
                return ForwardingVerdict(
                    ForwardingVerdictStatus.DEGRADED,
                    f"target {target_ip}: forwarded phone traffic on unexpected "
                    f"interface {wrong_iface[0].interface}, expected "
                    f"{expected_interface}",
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
            if len(settled) < self.min_unforwarded_to_degrade:
                return ForwardingVerdict(
                    ForwardingVerdictStatus.IDLE,
                    f"target {target_ip}: {len(settled)} unforwarded packet(s) "
                    f"below transient threshold {self.min_unforwarded_to_degrade}",
                    last_seen_age,
                    len(inbound),
                    len(forwarded),
                )
            return ForwardingVerdict(
                ForwardingVerdictStatus.DEGRADED,
                f"target {target_ip}: {len(settled)} inbound phone packet(s) older "
                f"than the correlation window were not forwarded on the expected "
                f"path (top flows: {self._flow_summary(settled) or 'n/a'})",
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
