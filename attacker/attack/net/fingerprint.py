"""Optional, informational nmap fingerprinting.

This is **not** identity and it never changes the target set. ARP poisoning only
needs IP + MAC, which discovery already provides. nmap can suggest an OS/vendor
or list open ports, but mobile devices commonly hide behind firewalls, sleep,
use randomized MACs, and share TCP/IP fingerprints — so an OS guess is
evidence, not proof that a device is a phone or that it runs the app.

Use ``attack.py fingerprint --authorized`` when you want the extra labels for your
course evidence; ``attack.py run`` targets every discovered device regardless.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from ..clock import Clock
from .discovery import DiscoveredDevice

DEFAULT_PORTS = "22,80,443,5555,6203,62078,5353,1900"


@dataclass(frozen=True)
class DeviceFingerprint:
    ip: str
    mac: str
    hostname: str = ""
    os_guess: str = ""
    os_accuracy: int = 0
    vendor: str = ""
    open_ports: tuple[int, ...] = ()
    service_hints: tuple[str, ...] = ()
    error: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "os_guess": self.os_guess,
            "os_accuracy": self.os_accuracy,
            "vendor": self.vendor,
            "open_ports": list(self.open_ports),
            "service_hints": list(self.service_hints),
            "error": self.error,
        }


def parse_nmap_xml(xml_text: str) -> dict[str, DeviceFingerprint]:
    """Pure parser for ``nmap -oX -`` output (OS/port/hostname hints)."""
    root = ET.fromstring(xml_text)
    results: dict[str, DeviceFingerprint] = {}
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = ""
        mac = ""
        for address in host.findall("address"):
            if address.get("addrtype") == "ipv4":
                ip = address.get("addr", "")
            elif address.get("addrtype") == "mac":
                mac = (address.get("addr") or "").lower()
        if not ip:
            continue
        hostname = ""
        hostnames = host.find("hostnames")
        if hostnames is not None:
            first = hostnames.find("hostname")
            if first is not None:
                hostname = first.get("name", "")
        ports: list[int] = []
        hints: list[str] = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                try:
                    ports.append(int(port.get("portid", "0")))
                except ValueError:
                    continue
                service = port.find("service")
                if service is not None:
                    name = service.get("name", "")
                    product = service.get("product", "")
                    version = service.get("version", "")
                    hint = " ".join(part for part in (name, product, version) if part)
                    if hint:
                        hints.append(hint)
        os_guess = ""
        os_accuracy = 0
        vendor = ""
        for match in host.findall("os/osmatch"):
            try:
                accuracy = int(match.get("accuracy", "0"))
            except ValueError:
                accuracy = 0
            if accuracy > os_accuracy:
                os_guess = match.get("name", "")
                os_accuracy = accuracy
            osclass = match.find("osclass")
            if osclass is not None and not vendor:
                vendor = osclass.get("vendor", "")
        if not vendor:
            os_el = host.find("os")
            if os_el is not None:
                for osclass in os_el.findall("osclass"):
                    vendor = osclass.get("vendor", "")
                    if vendor:
                        break
        results[ip] = DeviceFingerprint(
            ip=ip,
            mac=mac,
            hostname=hostname,
            os_guess=os_guess,
            os_accuracy=os_accuracy,
            vendor=vendor,
            open_ports=tuple(sorted(ports)),
            service_hints=tuple(hints[:5]),
        )
    return results


class NmapFingerprinter:
    def __init__(
        self,
        clock: Clock,
        *,
        ports: str = DEFAULT_PORTS,
        timeout_s: float = 120.0,
    ) -> None:
        self.clock = clock
        self.ports = ports
        self.timeout_s = timeout_s

    def fingerprint(self, devices: list[DiscoveredDevice]) -> list[DeviceFingerprint]:
        if not devices:
            return []
        if shutil.which("nmap") is None:
            return [
                DeviceFingerprint(
                    ip=device.ip,
                    mac=device.mac,
                    error="nmap not installed (apt install nmap)",
                )
                for device in devices
            ]
        command = ["nmap", "-Pn", "-T4", "-sV", "--version-light", "-p", self.ports]
        if os.geteuid() == 0:
            command += ["-O", "--osscan-guess", "--max-os-tries", "1"]
        command += ["-oX", "-", *[device.ip for device in devices]]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return [
                DeviceFingerprint(ip=device.ip, mac=device.mac, error=f"nmap failed: {exc}")
                for device in devices
            ]
        try:
            parsed = parse_nmap_xml(completed.stdout)
        except ET.ParseError as exc:
            return [
                DeviceFingerprint(ip=device.ip, mac=device.mac, error=f"nmap XML malformed: {exc}")
                for device in devices
            ]
        results: list[DeviceFingerprint] = []
        for device in devices:
            found = parsed.get(device.ip)
            if found is None:
                results.append(
                    DeviceFingerprint(
                        ip=device.ip, mac=device.mac, error="no nmap result"
                    )
                )
            else:
                results.append(
                    DeviceFingerprint(
                        **{**found.__dict__, "mac": found.mac or device.mac}
                    )
                )
        return results
