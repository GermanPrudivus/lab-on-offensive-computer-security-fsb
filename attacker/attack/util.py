"""Small helpers: MAC/IP normalization, subnets, redaction."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|private[_-]?key)\b\s*[=:]\s*\S+"
)


def normalize_mac(value: str) -> str:
    """Lower-case, colon-separated MAC. Raises ValueError on bad input."""
    mac = value.strip().lower().replace("-", ":")
    if not _MAC_RE.match(mac):
        raise ValueError(f"invalid MAC address: {value!r}")
    return mac


def valid_mac(value: str) -> bool:
    try:
        normalize_mac(value)
    except ValueError:
        return False
    return True


def normalize_ip(value: str) -> str:
    return str(ipaddress.IPv4Address(value.strip()))


def subnet_of(address: str, prefixlen: int) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(f"{address}/{prefixlen}", strict=False)


def parse_subnet(value: str) -> ipaddress.IPv4Network:
    network = ipaddress.IPv4Network(value.strip(), strict=False)
    if network.version != 4:
        raise ValueError("only IPv4 local networks are supported")
    return network


def ip_in_subnet(ip: str, subnet: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(subnet, strict=False)
    except (ipaddress.AddressValueError, ValueError):
        return False


def redact(text: str) -> str:
    """Remove credential-looking key/value pairs from a log line."""
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}=<redacted>", text)


def one_line(text: object) -> str:
    return " ".join(str(text).split())


def format_set(values: Iterable[object]) -> str:
    items = [str(v) for v in values]
    return ",".join(items) if items else "-"
