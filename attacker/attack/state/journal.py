"""Attack-owned change journal and idempotent restoration.

The journal lives in the attack state directory (outside disposable worker
state) and records, for every setting/rule/file the attack touches:

  * the prior value or ownership,
  * the value this attack applied,
  * whether the change was attack-owned or a pre-existing setting/rule.

Restoration removes only attack-created rules, restores forwarding to its
recorded prior value, refuses to overwrite a concurrent operator change, and
reports one explicit status per item. Unresolved items keep the journal on disk.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from .host import GatewayRestore, HostStateAdapter, rule_key


class ItemStatus(str, Enum):
    PASS = "Pass"
    FAILED = "Failed"
    PENDING = "Pending"
    UNKNOWN = "Unknown"
    UNVERIFIED = "Unverified"
    NOT_APPLICABLE = "Not applicable"


UNRESOLVED_STATUSES = {ItemStatus.FAILED, ItemStatus.PENDING, ItemStatus.UNKNOWN}


@dataclass
class ChangeEntry:
    kind: str
    name: str
    scope: str
    prior: Any
    applied: Any
    attack_owned: bool
    status: ItemStatus
    reason: str
    applied_at: float
    restored_at: float | None = None
    detail: str = ""

    @property
    def unresolved(self) -> bool:
        return self.status in UNRESOLVED_STATUSES

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ChangeEntry":
        raw = dict(raw)
        raw["status"] = ItemStatus(raw["status"])
        return cls(**raw)


@dataclass
class PhoneRestore:
    ip: str
    mac: str
    status: ItemStatus
    result: GatewayRestore

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "status": self.status.value,
            "result": asdict(self.result),
        }


@dataclass
class CleanupReport:
    run_id: str
    started_at: float
    finished_at: float = 0.0
    items: list[ChangeEntry] = field(default_factory=list)
    workers_stopped: bool = False
    workers_overlapping: bool = False
    phone_arps: list[PhoneRestore] = field(default_factory=list)
    connectivity: str = "not checked"
    notes: list[str] = field(default_factory=list)

    @property
    def phone_arp(self) -> GatewayRestore | None:
        return self.phone_arps[0].result if self.phone_arps else None

    @property
    def phone_arp_status(self) -> ItemStatus:
        if not self.phone_arps:
            return ItemStatus.NOT_APPLICABLE
        statuses = {item.status for item in self.phone_arps}
        if statuses == {ItemStatus.UNVERIFIED}:
            return ItemStatus.UNVERIFIED
        return ItemStatus.NOT_APPLICABLE if statuses == {ItemStatus.NOT_APPLICABLE} else ItemStatus.UNVERIFIED

    @property
    def unresolved(self) -> bool:
        return (
            not self.workers_stopped
            or self.workers_overlapping
            or any(item.unresolved for item in self.items)
        )

    def add(self, entry: ChangeEntry) -> None:
        self.items.append(entry)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "workers_stopped": self.workers_stopped,
            "workers_overlapping": self.workers_overlapping,
            "phone_arp_status": self.phone_arp_status.value,
            "phone_arps": [item.to_dict() for item in self.phone_arps],
            "connectivity": self.connectivity,
            "unresolved": self.unresolved,
            "notes": list(self.notes),
            "items": [item.to_dict() for item in self.items],
        }

    def summary_lines(self) -> list[str]:
        lines = [f"workers_stopped={self.workers_stopped} overlapping={self.workers_overlapping}"]
        for item in self.items:
            lines.append(
                f"{item.name}: {item.status.value} ({item.reason})"
                if item.reason
                else f"{item.name}: {item.status.value}"
            )
        if self.phone_arps:
            for item in self.phone_arps:
                lines.append(
                    f"phone ARP state {item.ip} ({item.mac}): {item.status.value} "
                    f"({item.result.detail})"
                )
        else:
            lines.append("phone ARP state: Not applicable (no applicable target)")
        lines.append(f"connectivity: {self.connectivity}")
        return lines


class ChangeJournal:
    def __init__(self, run_id: str, created_at: float) -> None:
        self.run_id = run_id
        self.created_at = created_at
        self.entries: list[ChangeEntry] = []
        self.files: dict[str, bool] = {}
        self.path: str | None = None

    # -- application -----------------------------------------------------
    def apply_forwarding(
        self, host: HostStateAdapter, desired: int, now: float
    ) -> ChangeEntry:
        try:
            prior = host.get_ipv4_forwarding()
        except Exception as exc:  # noqa: BLE001 - surface as a failed item
            entry = ChangeEntry(
                kind="forwarding",
                name="net.ipv4.ip_forward",
                scope="sysctl",
                prior=None,
                applied=desired,
                attack_owned=False,
                status=ItemStatus.FAILED,
                reason=f"cannot read forwarding: {exc}",
                applied_at=now,
            )
            self.entries.append(entry)
            return entry
        if prior == desired:
            entry = ChangeEntry(
                kind="forwarding",
                name="net.ipv4.ip_forward",
                scope="sysctl",
                prior=prior,
                applied=prior,
                attack_owned=False,
                status=ItemStatus.NOT_APPLICABLE,
                reason=f"already {prior}; no change made",
                applied_at=now,
            )
        else:
            try:
                host.set_ipv4_forwarding(desired)
                current = host.get_ipv4_forwarding()
                ok = current == desired
            except Exception as exc:  # noqa: BLE001
                current = None
                ok = False
                reason = f"changing {prior} -> {desired} failed: {exc}"
            else:
                reason = (
                    f"changed {prior} -> {desired}"
                    if ok
                    else f"set {desired} but read back {current}"
                )
            entry = ChangeEntry(
                kind="forwarding",
                name="net.ipv4.ip_forward",
                scope="sysctl",
                prior=prior,
                applied=desired,
                attack_owned=True,
                status=ItemStatus.PASS if ok else ItemStatus.FAILED,
                reason=reason,
                applied_at=now,
            )
        self.entries.append(entry)
        return entry

    def apply_rule(
        self, host: HostStateAdapter, table: str, chain: str, spec: str, now: float
    ) -> ChangeEntry:
        spec = rule_key(spec)
        name = f"{table}/{chain}: {spec}"
        try:
            existing = host.list_rules(table, chain)
        except Exception as exc:  # noqa: BLE001
            entry = ChangeEntry(
                kind="rule",
                name=name,
                scope=f"{table}/{chain}",
                prior=None,
                applied=spec,
                attack_owned=False,
                status=ItemStatus.FAILED,
                reason=f"cannot list rules: {exc}",
                applied_at=now,
            )
            self.entries.append(entry)
            return entry
        if spec in existing:
            entry = ChangeEntry(
                kind="rule",
                name=name,
                scope=f"{table}/{chain}",
                prior=spec,
                applied=spec,
                attack_owned=False,
                status=ItemStatus.NOT_APPLICABLE,
                reason="identical rule already existed; preserved",
                applied_at=now,
            )
        else:
            try:
                host.add_rule(table, chain, spec)
                present = spec in host.list_rules(table, chain)
                reason = "attack-created rule" if present else "rule missing after insert"
            except Exception as exc:  # noqa: BLE001
                present = False
                reason = f"rule insert failed: {exc}"
            entry = ChangeEntry(
                kind="rule",
                name=name,
                scope=f"{table}/{chain}",
                prior=None,
                applied=spec,
                attack_owned=True,
                status=ItemStatus.PASS if present else ItemStatus.FAILED,
                reason=reason,
                applied_at=now,
            )
        self.entries.append(entry)
        return entry

    def track_file(self, path: str) -> None:
        if path not in self.files:
            self.files[path] = pathlib.Path(path).exists()

    # -- restoration -----------------------------------------------------
    def restore(
        self,
        host: HostStateAdapter,
        report: CleanupReport,
        now: float,
        phones: tuple[tuple[str, str, str, str], ...] = (),
        *,
        identity_applicable: bool = False,
        connectivity_probe: bool = True,
    ) -> CleanupReport:
        """Restore every attack-owned change. Safe to call more than once."""
        for entry in reversed(self.entries):
            if not entry.attack_owned:
                entry.status = ItemStatus.NOT_APPLICABLE
                report.add(entry)
                continue
            if entry.restored_at is not None and entry.status is ItemStatus.PASS:
                # Already restored by an earlier (possibly crashed) cleanup.
                report.add(entry)
                continue
            if entry.kind == "forwarding":
                self._restore_forwarding(host, entry, now)
            elif entry.kind == "rule":
                self._restore_rule(host, entry, now)
            report.add(entry)

        self._cleanup_files(report, now)

        connectivity: list[str] = []
        for index, (phone_ip, phone_mac, gateway_ip, interface) in enumerate(phones):
            if not identity_applicable:
                report.phone_arps.append(
                    PhoneRestore(
                        phone_ip,
                        phone_mac,
                        ItemStatus.NOT_APPLICABLE,
                        GatewayRestore(
                            False,
                            "not attempted: target identity/network is no longer applicable",
                        ),
                    )
                )
                continue
            try:
                restored = host.restore_phone_gateway(
                    phone_ip, phone_mac, gateway_ip, interface
                )
            except Exception as exc:  # noqa: BLE001 - cleanup must not crash
                restored = GatewayRestore(False, f"ARP restore failed: {exc}")
            report.phone_arps.append(
                PhoneRestore(phone_ip, phone_mac, ItemStatus.UNVERIFIED, restored)
            )
            if connectivity_probe and index < 3:
                observed = host.probe_connectivity(phone_ip, 1.0)
                connectivity.append(
                    f"{phone_ip}=" + ("observed" if observed else "not observed")
                )
        if connectivity:
            report.connectivity = "ping " + ", ".join(connectivity)
        elif phones:
            report.connectivity = "not checked"
        report.finished_at = now
        report.notes.append(
            "phone ARP cache cannot be inspected from the host, so its exact state "
            "remains Unverified; only observed connectivity is reported"
        )
        return report

    def _restore_forwarding(
        self, host: HostStateAdapter, entry: ChangeEntry, now: float
    ) -> None:
        try:
            current = host.get_ipv4_forwarding()
        except Exception as exc:  # noqa: BLE001
            entry.status = ItemStatus.UNKNOWN
            entry.reason = f"cannot read forwarding during restore: {exc}"
            entry.restored_at = now
            return
        if current != entry.applied:
            entry.status = ItemStatus.UNVERIFIED
            entry.reason = (
                f"concurrent change: expected attack value {entry.applied}, found "
                f"{current}; prior value {entry.prior} not forced back"
            )
            entry.restored_at = now
            return
        host.set_ipv4_forwarding(int(entry.prior))
        readback = host.get_ipv4_forwarding()
        if readback == entry.prior:
            entry.status = ItemStatus.PASS
            entry.reason = f"restored to prior value {entry.prior}"
        else:
            entry.status = ItemStatus.FAILED
            entry.reason = f"wanted {entry.prior}, read back {readback}"
        entry.restored_at = now

    def _restore_rule(
        self, host: HostStateAdapter, entry: ChangeEntry, now: float
    ) -> None:
        table, chain = entry.scope.split("/", 1)
        try:
            present = entry.applied in host.list_rules(table, chain)
            if not present:
                entry.status = ItemStatus.PASS
                entry.reason = "attack-created rule already absent"
                entry.restored_at = now
                return
            host.delete_rule(table, chain, entry.applied)
            if entry.applied in host.list_rules(table, chain):
                entry.status = ItemStatus.FAILED
                entry.reason = "rule still present after delete"
            else:
                entry.status = ItemStatus.PASS
                entry.reason = "attack-created rule removed"
            entry.restored_at = now
        except Exception as exc:  # noqa: BLE001
            entry.status = ItemStatus.FAILED
            entry.reason = f"rule restore failed: {exc}"
            entry.restored_at = now

    def _cleanup_files(self, report: CleanupReport, now: float) -> None:
        for path, existed_prior in self.files.items():
            if existed_prior:
                continue
            try:
                pathlib.Path(path).unlink(missing_ok=True)
                status = ItemStatus.PASS
                reason = "removed attack-created runtime file"
            except OSError as exc:
                status = ItemStatus.FAILED
                reason = f"could not remove runtime file: {exc}"
            report.add(
                ChangeEntry(
                    kind="file",
                    name=path,
                    scope="file",
                    prior="absent",
                    applied="created",
                    attack_owned=True,
                    status=status,
                    reason=reason,
                    applied_at=now,
                    restored_at=now,
                )
            )

    # -- persistence -----------------------------------------------------
    def save(self, path: str) -> None:
        self.path = path
        target = pathlib.Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "run_id": self.run_id,
            "created_at": self.created_at,
            "files": self.files,
            "entries": [entry.to_dict() for entry in self.entries],
        }
        fd, tmp = tempfile.mkstemp(prefix=".journal-", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    @classmethod
    def load(cls, path: str) -> "ChangeJournal":
        payload = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        journal = cls(payload["run_id"], float(payload["created_at"]))
        journal.files = {str(k): bool(v) for k, v in payload.get("files", {}).items()}
        journal.entries = [ChangeEntry.from_dict(raw) for raw in payload.get("entries", [])]
        journal.path = path
        return journal
