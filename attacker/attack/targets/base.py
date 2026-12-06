"""Target identity model for discovered devices."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Target:
    ip: str
    mac: str
    source: str
    observed_at: float
    age_s: float = 0.0

    def describe(self) -> str:
        return f"{self.ip} mac={self.mac} source={self.source} age={self.age_s:.0f}s"


@dataclass(frozen=True)
class TargetRefresh:
    status: str
    targets: tuple[Target, ...]
    added: tuple[Target, ...]
    removed: tuple[Target, ...]
    changed: tuple[tuple[Target, Target], ...]
    mac_changed: bool
    needs_reenrollment: bool
    attempts: int
    retry_exhausted: bool
    reason: str

    @property
    def usable(self) -> bool:
        return bool(self.targets) and not self.needs_reenrollment

    @property
    def ip_changed(self) -> bool:
        return bool(self.changed)
