from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from attack.state import ChangeJournal, CleanupReport, ItemStatus, rule_key

from .helpers import FakeHost

NOW = 1000.0
NAT = ("nat", "POSTROUTING")


def report(journal: ChangeJournal, host: FakeHost, **kwargs) -> CleanupReport:
    cleanup = CleanupReport(run_id="t", started_at=0.0, workers_stopped=True)
    return journal.restore(host, cleanup, NOW + 5, **kwargs)


class ForwardingJournalTests(unittest.TestCase):
    def test_preexisting_forwarding_is_not_changed_or_disabled(self) -> None:
        host = FakeHost(forwarding=1)
        journal = ChangeJournal("t", NOW)
        entry = journal.apply_forwarding(host, 1, NOW)
        self.assertFalse(entry.attack_owned)
        self.assertEqual(entry.status, ItemStatus.NOT_APPLICABLE)
        self.assertEqual(host.mutations, [])
        cleanup = report(journal, host)
        self.assertEqual(host.forwarding, 1)
        self.assertFalse(cleanup.unresolved)

    def test_forwarding_is_restored_to_prior_value(self) -> None:
        host = FakeHost(forwarding=0)
        journal = ChangeJournal("t", NOW)
        entry = journal.apply_forwarding(host, 1, NOW)
        self.assertTrue(entry.attack_owned)
        self.assertEqual(entry.status, ItemStatus.PASS)
        self.assertEqual(host.forwarding, 1)
        cleanup = report(journal, host)
        self.assertEqual(host.forwarding, 0)
        self.assertEqual(entry.status, ItemStatus.PASS)
        self.assertFalse(cleanup.unresolved)

    def test_concurrent_forwarding_change_is_reported_not_overwritten(self) -> None:
        host = FakeHost(forwarding=0)
        journal = ChangeJournal("t", NOW)
        journal.apply_forwarding(host, 1, NOW)
        host.forwarding = 0  # another operator changed it after our attack set 1
        cleanup = report(journal, host)
        entry = journal.entries[0]
        self.assertEqual(entry.status, ItemStatus.UNVERIFIED)
        self.assertIn("concurrent change", entry.reason)
        self.assertEqual(host.forwarding, 0)
        self.assertFalse(cleanup.unresolved)  # Unverified is reported, not a failure


class RuleJournalTests(unittest.TestCase):
    def test_identical_preexisting_rule_is_preserved(self) -> None:
        host = FakeHost(rules={NAT: ["-o wlan0 -j MASQUERADE"]})
        journal = ChangeJournal("t", NOW)
        entry = journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", NOW)
        self.assertFalse(entry.attack_owned)
        self.assertEqual(entry.status, ItemStatus.NOT_APPLICABLE)
        report(journal, host)
        self.assertEqual(host.list_rules(*NAT), ("-o wlan0 -j MASQUERADE",))
        self.assertEqual(host.mutations, [])

    def test_only_attack_created_rule_is_removed(self) -> None:
        host = FakeHost(rules={NAT: ["-o eth0 -j MASQUERADE"]})
        journal = ChangeJournal("t", NOW)
        entry = journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", NOW)
        self.assertTrue(entry.attack_owned)
        self.assertIn("-o wlan0 -j MASQUERADE", host.list_rules(*NAT))
        cleanup = report(journal, host)
        self.assertEqual(host.list_rules(*NAT), ("-o eth0 -j MASQUERADE",))
        self.assertFalse(cleanup.unresolved)

    def test_restore_is_idempotent(self) -> None:
        host = FakeHost()
        journal = ChangeJournal("t", NOW)
        journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", NOW)
        report(journal, host)
        cleanup = report(journal, host)
        self.assertFalse(cleanup.unresolved)
        self.assertEqual(journal.entries[0].status, ItemStatus.PASS)

    def test_failed_insert_is_reported_and_not_claimed_as_clean(self) -> None:
        host = FakeHost()
        host.fail_add = True
        journal = ChangeJournal("t", NOW)
        entry = journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", NOW)
        self.assertEqual(entry.status, ItemStatus.FAILED)
        self.assertIn("insert failed", entry.reason)

    def test_failed_delete_leaves_journal_unresolved(self) -> None:
        host = FakeHost()
        journal = ChangeJournal("t", NOW)
        journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", NOW)
        host.fail_delete = True
        cleanup = report(journal, host)
        self.assertTrue(cleanup.unresolved)
        self.assertEqual(journal.entries[0].status, ItemStatus.FAILED)


class FileAndPersistenceTests(unittest.TestCase):
    def test_only_attack_created_files_are_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            preexisting = Path(tmp) / "preexisting.log"
            preexisting.write_text("evidence")
            created = Path(tmp) / "runtime.tmp"
            journal = ChangeJournal("t", NOW)
            journal.track_file(str(created))
            created.write_text("attack runtime")
            journal.track_file(str(preexisting))
            cleanup = report(journal, FakeHost())
            self.assertFalse(created.exists())
            self.assertTrue(preexisting.exists())
            self.assertFalse(cleanup.unresolved)

    def test_journal_roundtrip_preserves_statuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host = FakeHost()
            journal = ChangeJournal("run-x", NOW)
            journal.apply_forwarding(host, 1, NOW)
            journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", NOW)
            path = f"{tmp}/journal.json"
            journal.save(path)
            loaded = ChangeJournal.load(path)
            self.assertEqual(loaded.run_id, "run-x")
            self.assertEqual(len(loaded.entries), 2)
            self.assertEqual(loaded.entries[0].status, ItemStatus.PASS)
            self.assertEqual(
                loaded.entries[1].applied, rule_key("-o wlan0 -j MASQUERADE")
            )

    def test_restore_from_saved_journal_is_idempotent_across_processes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            host = FakeHost(forwarding=0)
            journal = ChangeJournal("t", NOW)
            journal.apply_forwarding(host, 1, NOW)
            path = f"{tmp}/journal.json"
            journal.save(path)

            loaded = ChangeJournal.load(path)
            first = report(loaded, host)
            self.assertFalse(first.unresolved)
            self.assertEqual(host.forwarding, 0)
            loaded.save(path)

            host_again = FakeHost(forwarding=0)
            second = report(ChangeJournal.load(path), host_again)
            self.assertFalse(second.unresolved)
            self.assertEqual(host_again.forwarding, 0)
            self.assertEqual(host_again.mutations, [])

    def test_phone_restore_not_attempted_when_identity_not_applicable(self) -> None:
        host = FakeHost()
        journal = ChangeJournal("t", NOW)
        cleanup = journal.restore(
            host,
            CleanupReport(run_id="t", started_at=0.0, workers_stopped=True),
            NOW,
            phones=(("192.168.48.50", "02:00:00:00:00:01", "192.168.48.1", "wlan0"),),
            identity_applicable=False,
        )
        self.assertEqual(cleanup.phone_arp_status, ItemStatus.NOT_APPLICABLE)
        self.assertEqual(host.gateway_restores, [])
        self.assertTrue(any("Unverified" in note for note in cleanup.notes))


if __name__ == "__main__":
    unittest.main()
