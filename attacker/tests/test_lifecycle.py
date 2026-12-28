from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from attack.clock import FakeClock
from attack.core import AttackState
from attack.state import ChangeJournal, ItemStatus

from .helpers import (
    ENROLLED_MAC,
    OTHER_MAC,
    PHONE_IP,
    FakeHost,
    Harness,
    config,
    device,
    discovery,
    observation,
    snapshot,
)


class LifecycleTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def harness(self, **kwargs) -> Harness:
        return Harness(self.state_dir, **kwargs)

    def targets(self, harness: Harness, *devices):
        return discovery(tuple(devices), scanned_at=harness.clock.now())


class ActivationAndCleanupTests(LifecycleTestCase):
    def test_happy_path_applies_and_restores_attack_changes(self) -> None:
        host = FakeHost(forwarding=0)
        harness = self.harness(host=host)
        controller = harness.to_running()

        self.assertEqual(host.forwarding, 1)
        self.assertIn("-o wlan0 -j MASQUERADE", host.list_rules("nat", "POSTROUTING"))
        self.assertEqual(set(controller.supervisor.instances), {"forwarding", "arp_dns"})
        self.assertEqual(harness.factories["arp_dns"].latest.starts, 1)

        controller.request_stop("test complete")
        harness.tick()
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertEqual(host.forwarding, 0)
        self.assertNotIn("-o wlan0 -j MASQUERADE", host.list_rules("nat", "POSTROUTING"))
        self.assertFalse(controller.cleanup_report.unresolved)
        self.assertEqual(controller.cleanup_report.phone_arp_status, ItemStatus.UNVERIFIED)
        self.assertEqual(len(host.gateway_restores), 1)
        self.assertFalse(controller.lock.acquired)
        self.assertEqual(controller.exit_code, 0)

        journal = json.loads(Path(controller.config.paths.journal_path).read_text())
        statuses = {entry["name"]: entry["status"] for entry in journal["entries"]}
        self.assertEqual(statuses["net.ipv4.ip_forward"], "Pass")

    def test_preexisting_forwarding_and_rule_are_preserved(self) -> None:
        host = FakeHost(
            forwarding=1,
            rules={
                ("nat", "POSTROUTING"): ["-o wlan0 -j MASQUERADE"],
                ("filter", "FORWARD"): [
                    f"-s {PHONE_IP}/32 -p udp -m udp --dport 53 -j DROP"
                ],
            },
        )
        harness = self.harness(host=host)
        controller = harness.to_running()
        controller.request_stop("done")
        harness.tick()
        self.assertEqual(host.forwarding, 1)
        self.assertEqual(host.list_rules("nat", "POSTROUTING"), ("-o wlan0 -j MASQUERADE",))
        self.assertEqual(host.mutations, [])
        for entry in controller.journal.entries:
            self.assertEqual(entry.status, ItemStatus.NOT_APPLICABLE)
        self.assertFalse(controller.cleanup_report.unresolved)

    def test_no_network_mutation_before_targets_are_found(self) -> None:
        harness = self.harness(discovery_results=[discovery(())])
        controller = harness.controller
        controller.start()
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertEqual(harness.host.mutations, [])
        self.assertIn("no devices discovered", controller.reason)

    def test_dry_run_makes_zero_changes_and_starts_no_workers(self) -> None:
        host = FakeHost(forwarding=0)
        harness = self.harness(cfg=config(self.state_dir, dry_run=True), host=host)
        controller = harness.to_running()
        self.assertEqual(controller.state, AttackState.RUNNING)
        self.assertEqual(host.mutations, [])
        self.assertEqual(controller.journal.entries, [])
        self.assertEqual(controller.supervisor.instances, {})
        self.assertEqual(harness.factories["arp_dns"].created, [])

        controller.request_stop("dry-run complete")
        harness.tick()
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertEqual(host.mutations, [])
        self.assertFalse(controller.cleanup_report.unresolved)
        self.assertEqual(controller.cleanup_report.phone_arp_status, ItemStatus.NOT_APPLICABLE)

    def test_cleanup_failure_is_reported_and_journal_retained(self) -> None:
        host = FakeHost(forwarding=0)
        harness = self.harness(host=host)
        controller = harness.to_running()
        host.fail_delete = True
        controller.request_stop("done")
        harness.tick()
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertTrue(controller.cleanup_report.unresolved)
        self.assertEqual(controller.exit_code, 5)
        self.assertTrue(Path(controller.config.paths.journal_path).exists())
        self.assertIn("Failed", harness.output())

    def test_shutdown_works_during_idle_traffic(self) -> None:
        harness = self.harness()
        controller = harness.to_running()
        harness.tick()
        self.assertIn("idle_unverified", harness.output())
        controller.request_stop("idle shutdown")
        harness.tick(advance=1)
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertFalse(controller.cleanup_report.unresolved)
        self.assertTrue(controller.cleanup_report.workers_stopped)


class TargetLifecycleTests(LifecycleTestCase):
    def test_target_loss_suspends_and_resumes_without_manual_restart(self) -> None:
        harness = self.harness(cfg=config(self.state_dir, scan_interval_s=5))
        controller = harness.to_running()
        first_arp = harness.factories["arp_dns"].latest

        harness.script_discovery(discovery((), scanned_at=harness.clock.now()))
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertFalse(first_arp.alive)
        self.assertNotIn("arp_dns", controller.supervisor.instances)
        self.assertIn("forwarding", controller.supervisor.instances)

        harness.script_discovery(
            self.targets(harness, device(PHONE_IP, mac=ENROLLED_MAC, observed_at=harness.clock.now()))
        )
        harness.tick()
        self.assertEqual(controller.state, AttackState.READY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)
        second_arp = harness.factories["arp_dns"].latest
        self.assertIsNot(second_arp, first_arp)
        self.assertTrue(second_arp.alive)

    def test_target_set_change_replaces_worker_without_overlap(self) -> None:
        harness = self.harness(cfg=config(self.state_dir, scan_interval_s=5))
        controller = harness.to_running()
        first_arp = harness.factories["arp_dns"].latest

        harness.script_discovery(
            self.targets(
                harness,
                device(PHONE_IP, mac=ENROLLED_MAC, observed_at=harness.clock.now()),
                device("192.168.48.60", mac=OTHER_MAC, observed_at=harness.clock.now()),
            )
        )
        harness.tick()
        second_arp = harness.factories["arp_dns"].latest
        self.assertIsNot(second_arp, first_arp)
        self.assertFalse(first_arp.alive)
        self.assertTrue(second_arp.alive)
        self.assertEqual(len(controller.targets.current_targets), 2)
        self.assertIn("target added", harness.output())

    def test_mac_reassignment_at_same_ip_replaces_target(self) -> None:
        harness = self.harness(cfg=config(self.state_dir, scan_interval_s=5))
        controller = harness.to_running()
        harness.script_discovery(
            self.targets(
                harness,
                device(PHONE_IP, mac="02:00:00:00:00:07", observed_at=harness.clock.now()),
            )
        )
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)
        self.assertEqual(controller.targets.current_targets[0].mac, "02:00:00:00:00:07")
        self.assertIn("target address update", harness.output())

    def test_retry_exhaustion_is_sticky_until_rearm(self) -> None:
        harness = self.harness(
            cfg=config(
                self.state_dir, scan_interval_s=5, discovery_retry_budget=1
            )
        )
        controller = harness.to_running()
        harness.script_discovery(discovery((), scanned_at=harness.clock.now()))
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        harness.script_discovery(discovery((), scanned_at=harness.clock.now()))
        harness.tick()
        self.assertTrue(controller.targets.retry_exhausted)

        harness.script_discovery(
            self.targets(harness, device(PHONE_IP, mac=ENROLLED_MAC, observed_at=harness.clock.now()))
        )
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertIn("re-arm", controller.reason)

        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)

        controller.rearm()
        self.assertEqual(controller.state, AttackState.IDENTIFY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.READY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)

    def test_scan_failure_waits_then_resumes(self) -> None:
        harness = self.harness(cfg=config(self.state_dir, scan_interval_s=5))
        controller = harness.to_running()
        harness.script_discovery(
            discovery((), error="ARP scan failed", scanned_at=harness.clock.now())
        )
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertIn("ARP scan failed", controller.reason)

        harness.script_discovery(
            self.targets(harness, device(PHONE_IP, mac=ENROLLED_MAC, observed_at=harness.clock.now()))
        )
        harness.tick()
        self.assertEqual(controller.state, AttackState.READY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)


class DegradedAndRecoveryTests(LifecycleTestCase):
    def test_worker_failure_recovers_within_budget(self) -> None:
        harness = self.harness()
        controller = harness.to_running()
        harness.factories["arp_dns"].latest.crash("injected worker crash")

        harness.tick()
        self.assertEqual(controller.state, AttackState.DEGRADED)
        self.assertIn("injected worker crash", harness.output())

        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)
        self.assertEqual(controller.recovery_attempts, 1)
        self.assertTrue(harness.factories["arp_dns"].created[-1].alive)

    def test_recovery_budget_exhaustion_stays_waiting_until_rearm(self) -> None:
        harness = self.harness(cfg=config(self.state_dir, recovery_budget=1))
        controller = harness.to_running()

        harness.factories["arp_dns"].latest.crash("first crash")
        harness.tick()
        self.assertEqual(controller.state, AttackState.DEGRADED)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)

        harness.factories["arp_dns"].latest.crash("second crash")
        harness.tick()
        self.assertEqual(controller.state, AttackState.DEGRADED)
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertTrue(controller.recovery_exhausted)

        for _ in range(2):
            harness.tick()
            self.assertEqual(controller.state, AttackState.WAITING)
        self.assertEqual(harness.factories["arp_dns"].created[-1].alive, False)

        controller.rearm()
        harness.tick()
        self.assertEqual(controller.state, AttackState.READY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)

    def test_overlapping_workers_are_refused_and_reported(self) -> None:
        from .helpers import FakeFactory

        harness = self.harness()
        stuck = FakeFactory(harness.clock, "arp_dns", ignore_stop=True)
        harness.controller._worker_factories = {
            "forwarding": harness.factories["forwarding"],
            "arp_dns": stuck,
        }
        controller = harness.to_running()
        stuck.latest.fail_health("unstoppable unhealthy worker")
        harness.tick()
        self.assertEqual(controller.state, AttackState.DEGRADED)
        harness.tick()
        self.assertEqual(controller.state, AttackState.DEGRADED)
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertTrue(controller.recovery_exhausted)
        self.assertTrue(controller.supervisor.overlap_detected)
        self.assertIn("still alive", controller.last_failure)

    def test_network_context_change_initiates_cleanup(self) -> None:
        harness = self.harness()
        controller = harness.to_running()
        harness.probe._candidates = [
            snapshot(address="10.0.0.5", prefixlen=24, gateway="10.0.0.1")
        ]
        harness.tick(advance=16)
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertIn("network changed", controller.stop_reason)
        self.assertFalse(controller.supervisor.instances)
        self.assertEqual(harness.host.gateway_restores, [])

    def test_unforwarded_target_traffic_does_not_abort_attack(self) -> None:
        harness = self.harness()
        controller = harness.to_running()
        now = harness.clock.now()
        for index in range(5):
            controller.observations.observe(
                observation(now - 10, sport=1234 + index), {PHONE_IP}
            )
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)
        self.assertIn("forwarding not verified", (controller.observation_verdict.detail if controller.observation_verdict else ""))


class AutoIpTests(LifecycleTestCase):
    def test_attack_ip_is_auto_detected_from_pinned_interface(self) -> None:
        harness = self.harness(
            cfg=config(self.state_dir, vps_ip="", scan_interval_s=5),
            probe_candidates=[snapshot(ipv6_address="2001:db8::3")],
        )
        controller = harness.to_running()
        self.assertEqual(controller.attack_ip, "192.168.48.10")
        worker = controller._make_arp_worker()
        self.assertEqual(worker.params.vps_ip, "192.168.48.10")
        self.assertEqual(worker.params.ipv6_address, "2001:db8::3")
        self.assertIn("IPv6 present", harness.output())

    def test_explicit_vps_ip_override_is_used(self) -> None:
        harness = self.harness()
        controller = harness.to_running()
        self.assertEqual(controller.attack_ip, "203.0.113.10")


class PreflightTests(LifecycleTestCase):
    def test_lock_contention_stops_before_any_change(self) -> None:
        harness = self.harness(lock_fail=True)
        controller = harness.controller
        controller.start()
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertEqual(controller.exit_code, 3)
        self.assertEqual(harness.host.mutations, [])
        self.assertIn("lock", controller.reason)

    def test_ambiguous_network_waits_then_pins_selected_interface(self) -> None:
        cfg = config(
            self.state_dir,
            interface=None,
            expected_subnet=None,
            revalidate_interval_s=15,
        )
        harness = self.harness(
            cfg=cfg,
            probe_candidates=[
                snapshot(interface="wlan0", gateway="192.168.48.1"),
                snapshot(
                    interface="tun0",
                    address="10.8.0.2",
                    prefixlen=24,
                    gateway="10.8.0.1",
                    mac="02:00:00:00:00:99",
                ),
            ],
        )
        controller = harness.controller
        controller.start()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertEqual(harness.host.mutations, [])

        harness.probe._candidates = [snapshot()]
        harness.tick(advance=16)
        self.assertEqual(controller.state, AttackState.READY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)
        self.assertEqual(harness.host.forwarding, 1)

    def test_unresolved_recovery_journal_blocks_start(self) -> None:
        clock = FakeClock()
        host = FakeHost()
        host.fail_add = True
        journal = ChangeJournal("old-attack", clock.now())
        journal.apply_rule(host, "nat", "POSTROUTING", "-o wlan0 -j MASQUERADE", clock.now())
        journal.save(f"{self.state_dir}/change-journal.json")

        harness = self.harness()
        controller = harness.controller
        controller.start()
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertEqual(controller.exit_code, 5)
        self.assertEqual(harness.host.mutations, [])
        self.assertIn("unresolved recovery journal", controller.reason)
        self.assertFalse(controller.lock.acquired)


if __name__ == "__main__":
    unittest.main()
