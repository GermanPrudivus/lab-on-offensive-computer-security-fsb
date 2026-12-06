"""Host network state adapter.

Every mutation the attack performs goes through this interface so it can be
journalled, tested against an injected fake, and made a no-op in dry-run mode.
The Linux adapter is deliberately narrow: IPv4 forwarding, NAT/redirect rules
in the ``nat`` table, and a best-effort phone gateway (ARP) restoration.
"""

from __future__ import annotations

import pathlib
import shlex
import subprocess
from dataclasses import dataclass
from typing import Protocol

from ..errors import MutationAttempted


def normalize_rule(spec: str) -> str:
    """Canonical rule text, rejecting add/delete/check action tokens."""
    tokens = shlex.split(spec)
    if any(token in ("-A", "-D", "-C", "--append", "--delete", "--check") for token in tokens):
        raise ValueError(f"rule spec must not contain an action flag: {spec!r}")
    if not tokens:
        raise ValueError("rule spec must not be empty")
    return " ".join(tokens)


def rule_key(spec: str) -> str:
    return " ".join(normalize_rule(spec).split())


@dataclass(frozen=True)
class HostSnapshot:
    ipv4_forwarding: int
    rules: dict[tuple[str, str], tuple[str, ...]]
    captured_at: float
    interface: str = ""

    def rules_for(self, table: str, chain: str) -> tuple[str, ...]:
        return self.rules.get((table, chain), ())


@dataclass(frozen=True)
class GatewayRestore:
    attempted: bool
    detail: str
    connectivity_observed: bool | None = None


class HostStateAdapter(Protocol):
    def snapshot(self) -> HostSnapshot: ...

    def get_ipv4_forwarding(self) -> int: ...

    def set_ipv4_forwarding(self, value: int) -> None: ...

    def list_rules(self, table: str, chain: str) -> tuple[str, ...]: ...

    def add_rule(self, table: str, chain: str, spec: str) -> None: ...

    def delete_rule(self, table: str, chain: str, spec: str) -> None: ...

    def restore_phone_gateway(
        self, phone_ip: str, phone_mac: str, gateway_ip: str, interface: str
    ) -> GatewayRestore: ...

    def probe_connectivity(self, phone_ip: str, timeout_s: float) -> bool | None: ...


def _run(argv: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=timeout)


class LinuxHostStateAdapter:
    """Linux (Kali) implementation using sysctl/iptables/ip."""

    def __init__(self, snapshot_rules: tuple[tuple[str, str], ...] | None = None) -> None:
        self._chains = snapshot_rules or (
            ("nat", "POSTROUTING"),
            ("nat", "PREROUTING"),
        )

    def get_ipv4_forwarding(self) -> int:
        proc = pathlib.Path("/proc/sys/net/ipv4/ip_forward")
        if proc.exists():
            return int(proc.read_text(encoding="ascii").strip())
        out = _run(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
        return int(out)

    def set_ipv4_forwarding(self, value: int) -> None:
        if value not in (0, 1):
            raise ValueError("IPv4 forwarding must be 0 or 1")
        _run(["sysctl", "-w", f"net.ipv4.ip_forward={value}"])

    def list_rules(self, table: str, chain: str) -> tuple[str, ...]:
        out = _run(["iptables", "-t", table, "-S", chain]).stdout
        rules: list[str] = []
        prefix = f"-A {chain} "
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith(prefix):
                continue
            spec = line[len(prefix) :].strip()
            if not spec:
                continue
            rules.append(rule_key(spec))
        return tuple(rules)

    def add_rule(self, table: str, chain: str, spec: str) -> None:
        _run(["iptables", "-t", table, "-A", chain, *shlex.split(spec)])

    def delete_rule(self, table: str, chain: str, spec: str) -> None:
        _run(["iptables", "-t", table, "-D", chain, *shlex.split(spec)])

    def snapshot(self) -> HostSnapshot:
        rules: dict[tuple[str, str], tuple[str, ...]] = {}
        for table, chain in self._chains:
            rules[(table, chain)] = self.list_rules(table, chain)
        return HostSnapshot(
            ipv4_forwarding=self.get_ipv4_forwarding(),
            rules=rules,
            captured_at=0.0,
        )

    def restore_phone_gateway(
        self, phone_ip: str, phone_mac: str, gateway_ip: str, interface: str
    ) -> GatewayRestore:
        try:
            from ..workers.scapy_engine import restore_arp_for_phone
        except ImportError as exc:  # pragma: no cover - depends on host packages
            return GatewayRestore(False, f"scapy unavailable, ARP restore not attempted: {exc}")
        try:
            gateway_mac = restore_arp_for_phone(interface, gateway_ip, phone_ip, phone_mac)
        except Exception as exc:  # noqa: BLE001 - report, never crash cleanup
            return GatewayRestore(False, f"ARP restore failed: {exc}")
        return GatewayRestore(
            True,
            f"sent corrected gateway mapping to {phone_ip} (gateway {gateway_ip} at {gateway_mac})",
        )

    def probe_connectivity(self, phone_ip: str, timeout_s: float) -> bool | None:
        try:
            completed = subprocess.run(
                ["ping", "-c", "1", "-W", str(max(1, int(timeout_s))), phone_ip],
                capture_output=True,
                timeout=timeout_s + 1,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return completed.returncode == 0


class DryRunHostStateAdapter:
    """Reads are delegated; every mutation raises and is recorded."""

    def __init__(self, inner: HostStateAdapter) -> None:
        self.inner = inner
        self.mutation_attempts: list[str] = []

    def _forbid(self, what: str) -> None:
        self.mutation_attempts.append(what)
        raise MutationAttempted(f"dry run attempted to change host state: {what}")

    def snapshot(self) -> HostSnapshot:
        return self.inner.snapshot()

    def get_ipv4_forwarding(self) -> int:
        return self.inner.get_ipv4_forwarding()

    def set_ipv4_forwarding(self, value: int) -> None:
        self._forbid(f"set_ipv4_forwarding({value})")

    def list_rules(self, table: str, chain: str) -> tuple[str, ...]:
        return self.inner.list_rules(table, chain)

    def add_rule(self, table: str, chain: str, spec: str) -> None:
        self._forbid(f"add_rule({table},{chain},{spec})")

    def delete_rule(self, table: str, chain: str, spec: str) -> None:
        self._forbid(f"delete_rule({table},{chain},{spec})")

    def restore_phone_gateway(
        self, phone_ip: str, phone_mac: str, gateway_ip: str, interface: str
    ) -> GatewayRestore:
        self._forbid("restore_phone_gateway")

    def probe_connectivity(self, phone_ip: str, timeout_s: float) -> bool | None:
        return self.inner.probe_connectivity(phone_ip, timeout_s)
