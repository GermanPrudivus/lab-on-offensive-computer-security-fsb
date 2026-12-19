"""Discover the host's internet-facing IPv4 interface (read-only).

The active interface is taken from the host's default IPv4 route; its local
address/prefix and link-layer address are read from the same interface. Nothing
here changes interface, route, or neighbor state.

Linux uses ``ip -j``; macOS (and other BSDs with ``route``/``ifconfig``) falls
back to those tools. Tests use ``StaticNetworkProbe``.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, replace
from typing import Any, Protocol

from ..util import normalize_ip, subnet_of


@dataclass(frozen=True)
class NetworkSnapshot:
    interface: str
    ifindex: int
    address: str
    prefixlen: int
    subnet: str
    gateway: str
    link_mac: str
    gateway_mac: str = ""
    ipv6_address: str = ""
    route_metric: int = 0
    operstate: str = "unknown"

    @property
    def network_id(self) -> str:
        return (
            f"{self.interface}/if{self.ifindex}/{self.link_mac}/"
            f"{self.subnet}/{self.gateway}"
        )

    def same_context(self, other: "NetworkSnapshot") -> bool:
        return self.network_id == other.network_id

    @property
    def gateway_known(self) -> bool:
        return bool(self.gateway_mac)

    def describe(self) -> str:
        return (
            f"iface={self.interface} addr={self.address}/{self.prefixlen} "
            f"subnet={self.subnet} gw={self.gateway} "
            f"gw_mac={self.gateway_mac or 'unknown'} mac={self.link_mac} "
            f"ipv6={self.ipv6_address or 'none'} "
            f"ifindex={self.ifindex} metric={self.route_metric}"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "interface": self.interface,
            "ifindex": self.ifindex,
            "address": self.address,
            "prefixlen": self.prefixlen,
            "subnet": self.subnet,
            "gateway": self.gateway,
            "link_mac": self.link_mac,
            "gateway_mac": self.gateway_mac,
            "ipv6_address": self.ipv6_address,
            "route_metric": self.route_metric,
            "operstate": self.operstate,
            "network_id": self.network_id,
        }


class NetworkProbe(Protocol):
    def collect(self) -> list[NetworkSnapshot]:
        """One candidate per IPv4 default route. May raise RuntimeError."""


def _run(argv: list[str], timeout: float = 5.0) -> str:
    completed = subprocess.run(
        argv, check=True, capture_output=True, text=True, timeout=timeout
    )
    return completed.stdout


# ---------------------------------------------------------------------------
# Linux: ip -j
# ---------------------------------------------------------------------------
def _interface_addresses(addrs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for entry in addrs:
        if entry.get("ifname") is None:
            continue
        ipv4 = [
            (a["local"], int(a["prefixlen"]))
            for a in entry.get("addr_info", [])
            if a.get("family") == "inet" and a.get("local") and a.get("prefixlen") is not None
        ]
        ipv6 = [
            str(a["local"])
            for a in entry.get("addr_info", [])
            if a.get("family") == "inet6" and a.get("local")
        ]
        index[entry["ifname"]] = {
            "ifindex": int(entry.get("ifindex", 0)),
            "mac": str(entry.get("address", "")).lower(),
            "operstate": str(entry.get("operstate", "unknown")).lower(),
            "ipv4": ipv4,
            "ipv6": ipv6,
        }
    return index


def routable_ipv6(addresses: list[str]) -> str:
    """Pick a usable non-link-local IPv6 address (global preferred, then ULA)."""
    candidates: list[ipaddress.IPv6Address] = []
    for raw in addresses:
        try:
            addr = ipaddress.IPv6Address(str(raw).split("%", 1)[0])
        except ValueError:
            continue
        if addr.is_link_local or addr.is_loopback or addr.is_multicast or addr.is_unspecified:
            continue
        candidates.append(addr)
    if not candidates:
        return ""
    candidates.sort(key=lambda addr: (not addr.is_global, str(addr)))
    return str(candidates[0])


def snapshots_from_ip_json(
    routes: list[dict[str, Any]], addrs: list[dict[str, Any]]
) -> list[NetworkSnapshot]:
    """Pure parser for ``ip -j -4 route`` / ``ip -j -4 addr`` output."""
    interfaces = _interface_addresses(addrs)
    candidates: list[NetworkSnapshot] = []
    seen: set[tuple[str, str, str]] = set()
    for route in routes:
        if route.get("dst") not in (None, "default"):
            continue
        dev = route.get("dev")
        gateway = route.get("gateway")
        if not dev or not gateway:
            continue
        info = interfaces.get(dev)
        if not info or not info["ipv4"]:
            continue
        address, prefixlen = info["ipv4"][0]
        try:
            gateway = normalize_ip(str(gateway))
            address = normalize_ip(str(address))
        except ValueError:
            continue
        subnet = str(subnet_of(address, prefixlen))
        key = (dev, gateway, subnet)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(
            NetworkSnapshot(
                interface=dev,
                ifindex=int(info["ifindex"]),
                address=address,
                prefixlen=prefixlen,
                subnet=subnet,
                gateway=gateway,
                link_mac=info["mac"],
                ipv6_address=routable_ipv6(info.get("ipv6", [])),
                route_metric=int(route.get("metric", 0)),
                operstate=str(info["operstate"]),
            )
        )
    return candidates


# ---------------------------------------------------------------------------
# macOS/BSD: route -n get default + ifconfig
# ---------------------------------------------------------------------------
_ROUTE_INTERFACE = re.compile(r"^\s*interface:\s*(\S+)\s*$", re.MULTILINE)
_ROUTE_GATEWAY = re.compile(r"^\s*gateway:\s*(\S+)\s*$", re.MULTILINE)


def parse_macos_route(text: str) -> tuple[str, str] | None:
    interface = _ROUTE_INTERFACE.search(text)
    gateway = _ROUTE_GATEWAY.search(text)
    if not interface or not gateway:
        return None
    return interface.group(1), gateway.group(1)


def _prefix_from_netmask(netmask: str) -> int:
    if netmask.lower().startswith("0x"):
        value = int(netmask, 16)
    else:
        value = int(ipaddress.IPv4Address(netmask))
    return ipaddress.IPv4Network(f"0.0.0.0/{ipaddress.IPv4Address(value)}").prefixlen


def parse_macos_ifconfig(text: str) -> dict[str, Any] | None:
    """Parse one ``ifconfig <iface>`` block into address/MAC/state."""
    iface_match = re.search(r"^(\S+):\s+flags=[^<\s]+<([^>]*)>", text, re.MULTILINE)
    if not iface_match:
        return None
    flags = iface_match.group(2)
    mac_match = re.search(r"^\s*ether\s+([0-9a-fA-F:]{17})\s*$", text, re.MULTILINE)
    inet_match = re.search(
        r"^\s*inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(\S+)", text, re.MULTILINE
    )
    if not inet_match:
        return None
    inet6_values = re.findall(
        r"^\s*inet6\s+([0-9a-fA-F:]+)(?:%|\s|$)", text, re.MULTILINE
    )
    status_match = re.search(r"^\s*status:\s*(\S+)\s*$", text, re.MULTILINE)
    status = (status_match.group(1) if status_match else "unknown").lower()
    if "UP" not in flags or status == "inactive":
        status = "down"
    elif status == "active":
        status = "up"
    address, netmask = inet_match.group(1), inet_match.group(2)
    try:
        address = normalize_ip(address)
        prefixlen = _prefix_from_netmask(netmask)
    except ValueError:
        return None
    return {
        "interface": iface_match.group(1),
        "address": address,
        "prefixlen": prefixlen,
        "mac": mac_match.group(1).lower() if mac_match else "",
        "operstate": status,
        "ipv6_address": routable_ipv6(inet6_values),
    }


def snapshot_from_macos(route_text: str, ifconfig_text: str) -> NetworkSnapshot | None:
    route = parse_macos_route(route_text)
    if route is None:
        return None
    interface, gateway = route
    info = parse_macos_ifconfig(ifconfig_text)
    if info is None or info["interface"] != interface:
        return None
    try:
        gateway = normalize_ip(gateway)
    except ValueError:
        return None
    return NetworkSnapshot(
        interface=interface,
        ifindex=0,
        address=info["address"],
        prefixlen=info["prefixlen"],
        subnet=str(subnet_of(info["address"], info["prefixlen"])),
        gateway=gateway,
        link_mac=info["mac"],
        ipv6_address=info.get("ipv6_address", ""),
        operstate=info["operstate"],
    )


# ---------------------------------------------------------------------------
# gateway MAC from the attacker's own neighbor/ARP table (read-only)
# ---------------------------------------------------------------------------
def neighbor_mac_from_ip_json(payload: str, ip: str) -> str:
    try:
        rows = json.loads(payload or "[]")
    except json.JSONDecodeError:
        return ""
    for row in rows:
        if str(row.get("dst", "")) != ip:
            continue
        if str(row.get("state", "")).upper() in ("FAILED", "INCOMPLETE"):
            continue
        return str(row.get("lladdr", "")).lower()
    return ""


def neighbor_mac_from_arp_text(text: str, ip: str) -> str:
    pattern = re.compile(
        r"\(?" + re.escape(ip) + r"\)?\s+at\s+([0-9a-fA-F:]{17})"
    )
    match = pattern.search(text)
    if not match:
        return ""
    mac = match.group(1).lower()
    return "" if mac == "ff:ff:ff:ff:ff:ff" else mac


def _scapy_arp_lookup(ip: str, iface: str, timeout_s: float) -> str:
    """Ask the gateway for its MAC (single ARP request; changes no settings)."""
    try:
        from scapy.all import ARP, Ether, conf, srp1  # type: ignore
    except ImportError:
        return ""
    try:
        conf.verb = 0
        answer = srp1(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
            iface=iface or None,
            timeout=max(0.5, timeout_s),
            verbose=False,
        )
    except Exception:  # noqa: BLE001 - best-effort informational lookup
        return ""
    return str(answer.hwsrc).lower() if answer is not None else ""


def lookup_neighbor_mac(ip: str, iface: str = "", timeout_s: float = 3.0) -> str:
    """Gateway MAC from Kali's ARP/neighbor table, else one ARP request."""
    if shutil.which("ip"):
        try:
            out = _run(["ip", "-j", "neigh", "show", ip], timeout_s)
        except (OSError, subprocess.SubprocessError):
            out = ""
        mac = neighbor_mac_from_ip_json(out, ip)
        if mac:
            return mac
    elif shutil.which("arp"):
        try:
            out = _run(["arp", "-n", ip], timeout_s)
        except (OSError, subprocess.SubprocessError):
            out = ""
        mac = neighbor_mac_from_arp_text(out, ip)
        if mac:
            return mac
    return _scapy_arp_lookup(ip, iface, timeout_s)


# ---------------------------------------------------------------------------
# probes
# ---------------------------------------------------------------------------
class LinuxNetworkProbe:
    """Read-only ``ip`` based probe."""

    def __init__(self, timeout_s: float = 5.0) -> None:
        self.timeout_s = timeout_s

    def collect(self) -> list[NetworkSnapshot]:
        routes = json.loads(_run(["ip", "-j", "-4", "route", "show", "default"], self.timeout_s) or "[]")
        # No -4 here: on some iproute2 versions -4 omits the link-layer
        # "address" (MAC) from the JSON; the parser already filters to IPv4.
        addrs = json.loads(_run(["ip", "-j", "addr", "show"], self.timeout_s) or "[]")
        return snapshots_from_ip_json(routes, addrs)


class MacOSNetworkProbe:
    """Read-only ``route``/``ifconfig`` probe (development/macOS development host)."""

    def __init__(self, timeout_s: float = 5.0) -> None:
        self.timeout_s = timeout_s

    def collect(self) -> list[NetworkSnapshot]:
        route_text = _run(["route", "-n", "get", "default"], self.timeout_s)
        route = parse_macos_route(route_text)
        if route is None:
            return []
        interface = route[0]
        ifconfig_text = _run(["ifconfig", interface], self.timeout_s)
        snapshot = snapshot_from_macos(route_text, ifconfig_text)
        return [snapshot] if snapshot else []


class SystemNetworkProbe:
    """Pick the probe supported by the current host."""

    def __init__(self, timeout_s: float = 5.0) -> None:
        self.timeout_s = timeout_s

    def collect(self) -> list[NetworkSnapshot]:
        if shutil.which("ip"):
            candidates = LinuxNetworkProbe(self.timeout_s).collect()
        elif shutil.which("route") and shutil.which("ifconfig"):
            candidates = MacOSNetworkProbe(self.timeout_s).collect()
        else:
            raise RuntimeError(
                "no supported network probe (need iproute2 or route/ifconfig)"
            )
        enriched: list[NetworkSnapshot] = []
        for candidate in candidates:
            mac = candidate.gateway_mac or lookup_neighbor_mac(
                candidate.gateway, candidate.interface, self.timeout_s
            )
            enriched.append(replace(candidate, gateway_mac=mac))
        return enriched


class StaticNetworkProbe:
    """Fixture probe; returns a fixed candidate list."""

    def __init__(self, candidates: list[NetworkSnapshot], error: str | None = None) -> None:
        self._candidates = list(candidates)
        self._error = error
        self.calls = 0

    def collect(self) -> list[NetworkSnapshot]:
        self.calls += 1
        if self._error:
            raise RuntimeError(self._error)
        return list(self._candidates)
