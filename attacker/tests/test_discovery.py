from __future__ import annotations

import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO

from attack.cli import main
from attack.core import AttackState
from attack.net.discovery import ArpScanDiscovery, filter_devices
from attack.targets import DiscoveredTargets

from .helpers import (
    ATTACKER_MAC,
    ENROLLED_MAC,
    GATEWAY,
    OTHER_MAC,
    FakeHost,
    Harness,
    config,
    device,
    discovery,
    snapshot,
)

NOW = 1_700_000_000.0
DEVICE_A = device("192.168.48.50", mac=ENROLLED_MAC, observed_at=NOW)
DEVICE_B = device("192.168.48.51", mac=OTHER_MAC, observed_at=NOW)


class FilterTests(unittest.TestCase):
    def cfg(self, **kwargs):
        return config("/tmp/discovery-filter", **kwargs)

    def test_excludes_gateway_host_self_and_foreign_networks(self) -> None:
        cfg = self.cfg()
        devices = [
            device(GATEWAY, mac="02:00:00:00:00:fe"),
            device("192.168.48.10", mac=ATTACKER_MAC),
            device("10.0.0.5", mac=OTHER_MAC),
            device("192.168.48.50", mac=ENROLLED_MAC),
        ]
        selected = filter_devices(devices, snapshot(), cfg.discovery)
        self.assertEqual([item.ip for item in selected], ["192.168.48.50"])

    def test_duplicate_addr_is_resolved_to_latest(self) -> None:
        cfg = self.cfg()
        devices = [
            device("192.168.48.50", mac=ENROLLED_MAC, observed_at=NOW),
            device("192.168.48.50", mac=OTHER_MAC, observed_at=NOW + 5),
        ]
        selected = filter_devices(devices, snapshot(), cfg.discovery)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].mac, OTHER_MAC)

    def test_max_targets_is_enforced(self) -> None:
        cfg = self.cfg(max_targets=2)
        devices = [
            device(f"192.168.48.{index}", mac=f"02:00:00:00:00:{index:02x}")
            for index in range(50, 55)
        ]
        self.assertEqual(len(filter_devices(devices, snapshot(), cfg.discovery)), 2)

    def test_scan_refuses_oversized_subnet(self) -> None:
        from attack.clock import FakeClock

        big = snapshot(address="10.0.0.1", prefixlen=8, gateway="10.0.0.254")
        result = ArpScanDiscovery(FakeClock(), max_scan_hosts=4096).scan(big, 1.0)
        self.assertFalse(result.ok)
        self.assertIn("max_scan_hosts", result.error)


class DiscoveredTargetsTests(unittest.TestCase):
    def manager(self, **kwargs) -> DiscoveredTargets:
        return DiscoveredTargets(config("/tmp/discovery-targets", **kwargs).discovery)

    def test_found_added_removed_and_reassigned(self) -> None:
        manager = self.manager()
        first = manager.refresh(discovery((DEVICE_A, DEVICE_B)), NOW, snapshot())
        self.assertEqual(first.status, "found")
        self.assertEqual(len(first.added), 2)
        self.assertEqual(
            {target.ip for target in manager.current_targets},
            {"192.168.48.50", "192.168.48.51"},
        )

        second = manager.refresh(
            discovery(
                (device("192.168.48.50", mac="02:00:00:00:00:07", observed_at=NOW + 1),)
            ),
            NOW + 1,
            snapshot(),
        )
        self.assertEqual([target.ip for target in second.removed], ["192.168.48.51"])
        self.assertEqual(len(second.changed), 1)
        self.assertEqual(second.changed[0][1].mac, "02:00:00:00:00:07")
        self.assertTrue(second.usable)

    def test_empty_scan_exhausts_retries_stickily(self) -> None:
        manager = self.manager(discovery_retry_budget=1)
        manager.refresh(discovery((DEVICE_A,)), NOW, snapshot())
        for offset in (10, 20):
            result = manager.refresh(
                discovery((), scanned_at=NOW + offset), NOW + offset, snapshot()
            )
        self.assertEqual(result.status, "absent")
        self.assertTrue(result.retry_exhausted)
        self.assertEqual(manager.current_targets, ())

        recovered = manager.refresh(
            discovery((DEVICE_A,), scanned_at=NOW + 30), NOW + 30, snapshot()
        )
        self.assertTrue(recovered.usable)
        self.assertTrue(recovered.retry_exhausted)

        manager.rearm()
        armed = manager.refresh(
            discovery((DEVICE_A,), scanned_at=NOW + 40), NOW + 40, snapshot()
        )
        self.assertFalse(armed.retry_exhausted)

    def test_scan_error_clears_targets(self) -> None:
        manager = self.manager()
        manager.refresh(discovery((DEVICE_A,)), NOW, snapshot())
        result = manager.refresh(
            discovery((), error="scan failed", scanned_at=NOW + 5),
            NOW + 5,
            snapshot(),
        )
        self.assertEqual(result.status, "source_error")
        self.assertEqual(manager.current_targets, ())


class DiscoveryLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.state_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_discovery_runs_against_all_found_devices(self) -> None:
        harness = Harness(
            self.state_dir,
            cfg=config(self.state_dir, scan_interval_s=5),
            discovery_results=[discovery((DEVICE_A, DEVICE_B))],
        )
        controller = harness.to_running()
        self.assertEqual(
            {target.ip for target in controller.targets.current_targets},
            {"192.168.48.50", "192.168.48.51"},
        )
        self.assertEqual(harness.factories["arp_dns"].latest.starts, 1)
        self.assertIn("TARGETING EVERY DEVICE", harness.output())

    def test_discovery_excludes_gateway_and_host(self) -> None:
        harness = Harness(
            self.state_dir,
            cfg=config(self.state_dir, scan_interval_s=5),
            discovery_results=[
                discovery(
                    (
                        DEVICE_A,
                        device(GATEWAY, mac="02:00:00:00:00:fe"),
                        device("192.168.48.10", mac=ATTACKER_MAC),
                    )
                )
            ],
        )
        controller = harness.to_running()
        self.assertEqual(
            [target.ip for target in controller.targets.current_targets],
            ["192.168.48.50"],
        )

    def test_target_set_change_restarts_worker_without_overlap(self) -> None:
        harness = Harness(
            self.state_dir,
            cfg=config(self.state_dir, scan_interval_s=5),
            discovery_results=[discovery((DEVICE_A, DEVICE_B))],
        )
        controller = harness.to_running()
        first = harness.factories["arp_dns"].latest
        harness.script_discovery(discovery((DEVICE_A,), scanned_at=harness.clock.now()))
        harness.tick(advance=6)
        second = harness.factories["arp_dns"].latest
        self.assertIsNot(first, second)
        self.assertFalse(first.alive)
        self.assertTrue(second.alive)
        self.assertEqual(
            [target.ip for target in controller.targets.current_targets],
            ["192.168.48.50"],
        )
        self.assertIn("target retired", harness.output())

    def test_zero_devices_waits_without_mutation_and_exhausts(self) -> None:
        harness = Harness(
            self.state_dir,
            cfg=config(
                self.state_dir, scan_interval_s=5, discovery_retry_budget=1
            ),
            discovery_results=[discovery(())],
            host=FakeHost(),
        )
        controller = harness.controller
        controller.start()
        self.assertEqual(controller.state, AttackState.IDENTIFY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertEqual(harness.host.mutations, [])
        harness.tick()
        self.assertTrue(controller.targets.retry_exhausted)

        # A later scan finding devices stays blocked until explicit re-arm.
        harness.script_discovery(discovery((DEVICE_A,), scanned_at=harness.clock.now()))
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertIn("re-arm", controller.reason)

        controller.rearm()
        harness.tick()
        self.assertEqual(controller.state, AttackState.READY)
        harness.tick()
        self.assertEqual(controller.state, AttackState.RUNNING)

    def test_discovery_source_error_waits(self) -> None:
        harness = Harness(
            self.state_dir,
            cfg=config(self.state_dir, scan_interval_s=5),
            discovery_results=[discovery((), error="ARP scan failed")],
        )
        controller = harness.controller
        controller.start()
        harness.tick()
        self.assertEqual(controller.state, AttackState.WAITING)
        self.assertIn("ARP scan failed", controller.reason)

    def test_discovery_dry_run_has_no_workers_or_mutations(self) -> None:
        host = FakeHost()
        harness = Harness(
            self.state_dir,
            cfg=config(self.state_dir, dry_run=True, scan_interval_s=5),
            discovery_results=[discovery((DEVICE_A, DEVICE_B))],
            host=host,
        )
        controller = harness.to_running()
        self.assertEqual(host.mutations, [])
        self.assertEqual(controller.supervisor.instances, {})
        self.assertEqual(harness.factories["arp_dns"].created, [])
        controller.request_stop("done")
        harness.tick()
        self.assertEqual(controller.state, AttackState.STOPPED)
        self.assertFalse(controller.cleanup_report.unresolved)

    def test_run_requires_authorized_flag(self) -> None:
        error = StringIO()
        with redirect_stderr(error):
            code = main(
                [
                    "run",
                    "--state-dir",
                    self.state_dir,
                    "--max-runtime",
                    "1",
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("authorized", error.getvalue())


if __name__ == "__main__":
    unittest.main()
