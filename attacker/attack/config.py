"""Settings and in-code fallbacks.

Lab-specific values come from environment variables or ``attacker/.env`` (see
``load_env_file``), falling back to the defaults below. The CLI can override
them for one run. Nothing about the attacked device is configured: the attack
discovers every device on the pinned local subnet.

ARP/DNS poisoning operates on the local IPv4 subnet of the internet-facing
interface — never public/internet addresses. IPv6 AAAA queries are answered per
policy in workers/scapy_engine.py; no IPv6 NDP/forwarding is implemented.
"""

from __future__ import annotations

import os
import pathlib
from dataclasses import dataclass, field, replace
from typing import Any

from .errors import ConfigError


def _parse_env_text(text: str) -> dict[str, str]:
    """Parse KEY=VALUE lines (optionally ``export``-prefixed, quotes stripped)."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def load_env_file(path: str | os.PathLike[str] | None = None) -> pathlib.Path | None:
    """Load a ``.env`` file without overriding already-set environment values.

    Search order: explicit ``path``, ``ATTACK_ENV_FILE``, ``attacker/.env``,
    ``./.env``. Returns the file that was loaded, if any. Real environment
    variables always win; CLI flags win over both.
    """
    candidates: list[pathlib.Path] = []
    if path is not None:
        candidates.append(pathlib.Path(path))
    elif os.environ.get("ATTACK_ENV_FILE"):
        candidates.append(pathlib.Path(os.environ["ATTACK_ENV_FILE"]))
    else:
        candidates.append(pathlib.Path(__file__).resolve().parent.parent / ".env")
        candidates.append(pathlib.Path.cwd() / ".env")
    for candidate in candidates:
        try:
            if not candidate.is_file():
                continue
            values = _parse_env_text(candidate.read_text(encoding="utf-8"))
        except OSError:
            continue
        for key, value in values.items():
            os.environ.setdefault(key, value)
        return candidate
    return None


load_env_file()

# --- attack defaults (from .env/environment, falling back to code) ------------
DEFAULT_DOMAIN = os.environ.get("ATTACK_DOMAIN", "api-lab.tera-finance.io")
DEFAULT_VPS_IP = os.environ.get("ATTACK_VPS_IP", "")
DEFAULT_STATE_DIR = os.environ.get("ATTACK_STATE_DIR", "/var/lib/arp-attack")
DEFAULT_ATTACK_NAME = os.environ.get("ATTACK_NAME", "arp-attack")


@dataclass(frozen=True)
class NetworkConfig:
    interface: str | None = None
    expected_subnet: str | None = None
    expected_gateway: str | None = None
    revalidate_interval_s: float = 15.0


@dataclass(frozen=True)
class DiscoveryConfig:
    scan_interval_s: float = 30.0
    timeout_s: float = 3.0
    max_targets: int = 32
    max_scan_hosts: int = 4096
    retry_budget: int = 3


@dataclass(frozen=True)
class LabConfig:
    domain: str = DEFAULT_DOMAIN
    vps_ip: str = DEFAULT_VPS_IP
    arp_interval_s: float = 0.25
    enable_nat: bool = True
    enable_dns_redirect: bool = False
    dns_redirect_spec: str = (
        "PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 53"
    )
    # SSL strip (third attack): off by default, opt-in via --ssl-strip.
    enable_ssl_strip: bool = False
    ssl_strip_listen_port: int = 10000
    ssl_strip_http_dport: int = 80
    ssl_strip_upstream_port: int = 443
    ssl_strip_upstream_tls: bool = True
    ssl_strip_verify_upstream: bool = False
    ssl_strip_secure_cookie: bool = True


@dataclass(frozen=True)
class LimitsConfig:
    shutdown_deadline_s: float = 10.0
    worker_heartbeat_timeout_s: float = 15.0
    recovery_budget: int = 2
    observation_window_s: float = 60.0
    observation_retention_s: float = 300.0
    observation_max_records: int = 500
    correlation_window_s: float = 5.0
    summary_interval_s: float = 15.0
    max_runtime_s: float = 0.0
    status_interval_s: float = 5.0


@dataclass(frozen=True)
class PathsConfig:
    state_dir: str = DEFAULT_STATE_DIR

    @property
    def journal_path(self) -> str:
        return f"{self.state_dir}/change-journal.json"

    @property
    def status_path(self) -> str:
        return f"{self.state_dir}/status.json"

    @property
    def lock_path(self) -> str:
        return f"{self.state_dir}/attack.lock"


@dataclass(frozen=True)
class AttackConfig:
    attack_name: str = DEFAULT_ATTACK_NAME
    dry_run: bool = False
    network: NetworkConfig = field(default_factory=NetworkConfig)
    discovery: DiscoveryConfig = field(default_factory=DiscoveryConfig)
    lab: LabConfig = field(default_factory=LabConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    paths: PathsConfig = field(default_factory=PathsConfig)
    workers: tuple[str, ...] = ("forwarding", "arp_dns")

    def validate(self) -> None:
        if "arp_dns" in self.workers and not self.lab.domain:
            raise ConfigError("the ARP/DNS worker needs lab.domain")
        if "ssl_strip" in self.workers:
            if not self.lab.enable_ssl_strip:
                raise ConfigError("the ssl_strip worker requires lab.enable_ssl_strip")
            if not self.lab.domain:
                raise ConfigError("the ssl_strip worker needs lab.domain")
            if not 1024 <= self.lab.ssl_strip_listen_port <= 65535:
                raise ConfigError(
                    "lab.ssl_strip_listen_port must be in 1024..65535"
                )
            if not 1 <= self.lab.ssl_strip_upstream_port <= 65535:
                raise ConfigError(
                    "lab.ssl_strip_upstream_port must be in 1..65535"
                )
        if self.discovery.max_targets < 1:
            raise ConfigError("discovery.max_targets must be >= 1")
        if self.discovery.max_targets > self.discovery.max_scan_hosts:
            raise ConfigError(
                "discovery.max_targets must not exceed discovery.max_scan_hosts"
            )
        if self.limits.observation_max_records < 10:
            raise ConfigError("limits.observation_max_records must be >= 10")


def default_settings() -> AttackConfig:
    return AttackConfig()


def build_settings(**overrides: Any) -> AttackConfig:
    """Apply overrides to the in-code defaults and validate."""
    settings = replace(default_settings(), **overrides)
    settings.validate()
    return settings
