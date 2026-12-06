"""Discovery-mode target manager (all devices on the pinned local subnet)."""

from __future__ import annotations

from ..config import DiscoveryConfig
from ..net.discovery import DiscoveryResult, DiscoveredDevice, filter_devices
from ..net.probe import NetworkSnapshot
from ..targets.base import Target, TargetRefresh


def _target(device: DiscoveredDevice, now: float) -> Target:
    return Target(
        ip=device.ip,
        mac=device.mac,
        source=device.source,
        observed_at=device.observed_at,
        age_s=max(0.0, now - device.observed_at),
    )


class DiscoveredTargets:
    """Multi-target manager for all devices on the pinned local subnet.

    Scans are bounded. A failed scan clears the target set so no unconfirmed
    device keeps being poisoned. Set changes are reported so the controller can
    restart the ARP worker (retiring removed targets) before any new activity.
    """

    mode = "discovered"

    def __init__(self, config: DiscoveryConfig, retry_budget: int | None = None) -> None:
        self.config = config
        self.retry_budget = (
            config.retry_budget if retry_budget is None else retry_budget
        )
        self._current: tuple[Target, ...] = ()
        self._attempts = 0
        self._retry_exhausted = False

    @property
    def current_targets(self) -> tuple[Target, ...]:
        return self._current

    @property
    def current_ips(self) -> set[str]:
        return {target.ip for target in self._current}

    @property
    def attempts(self) -> int:
        return self._attempts

    @property
    def retry_exhausted(self) -> bool:
        return self._retry_exhausted

    @property
    def needs_reenrollment(self) -> bool:
        # Discovery mode has no enrollment identity to invalidate.
        return False

    def rearm(self) -> None:
        self._attempts = 0
        self._retry_exhausted = False

    def refresh(
        self, result: DiscoveryResult, now: float, snapshot: NetworkSnapshot
    ) -> TargetRefresh:
        previous = {target.ip: target for target in self._current}
        if not result.ok:
            self._current = ()
            self._attempts += 1
            if self._attempts > self.retry_budget:
                self._retry_exhausted = True
            return TargetRefresh(
                status="source_error",
                targets=(),
                added=(),
                removed=tuple(previous.values()),
                changed=(),
                mac_changed=False,
                needs_reenrollment=False,
                attempts=self._attempts,
                retry_exhausted=self._retry_exhausted,
                reason=f"discovery source error ({result.source}): {result.error}",
            )

        devices = filter_devices(list(result.devices), snapshot, self.config)
        current = {device.ip: _target(device, now) for device in devices}

        added = tuple(target for ip, target in current.items() if ip not in previous)
        removed = tuple(target for ip, target in previous.items() if ip not in current)
        changed: list[tuple[Target, Target]] = []
        for ip, target in current.items():
            old = previous.get(ip)
            if old is not None and old.mac != target.mac:
                changed.append((old, target))

        self._current = tuple(sorted(current.values(), key=lambda t: _ip_key(t.ip)))
        if not self._current:
            self._attempts += 1
            if self._attempts > self.retry_budget:
                self._retry_exhausted = True
            return TargetRefresh(
                status="absent",
                targets=(),
                added=(),
                removed=removed,
                changed=tuple(changed),
                mac_changed=False,
                needs_reenrollment=False,
                attempts=self._attempts,
                retry_exhausted=self._retry_exhausted,
                reason=(
                    f"no devices discovered on {snapshot.subnet} "
                    f"(excluded gateway/host; max_targets={self.config.max_targets})"
                ),
            )

        self._attempts = 0
        reasons = [f"{len(self._current)} discovered device(s) on {snapshot.subnet}"]
        if added:
            reasons.append(f"added {len(added)}")
        if removed:
            reasons.append(f"removed {len(removed)}")
        if changed:
            reasons.append(f"{len(changed)} IP(s) reassigned to a different MAC")
        return TargetRefresh(
            status="found",
            targets=self._current,
            added=added,
            removed=removed,
            changed=tuple(changed),
            mac_changed=bool(changed),
            needs_reenrollment=False,
            attempts=0,
            retry_exhausted=self._retry_exhausted,
            reason="; ".join(reasons),
        )


def _ip_key(ip: str) -> tuple[int, int, int, int]:
    parts = ip.split(".")
    return tuple(int(part) for part in parts)  # type: ignore[return-value]
