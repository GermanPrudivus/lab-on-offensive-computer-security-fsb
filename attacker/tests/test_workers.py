from __future__ import annotations

import socket
import threading
import time
import unittest

from attack.clock import FakeClock
from attack.errors import WorkerError
from attack.workers import (
    ForwardingMaintenanceWorker,
    Supervisor,
    ThreadedWorker,
)
from attack.workers.scapy_engine import select_dns_answer
from attack.workers.strip_engine import _bind_listener

from .helpers import FakeFactory, FakeHost, FakeWorker


class ThreadedWorkerTests(unittest.TestCase):
    def test_healthy_heartbeat(self) -> None:
        clock = FakeClock(100.0)
        stop = threading.Event()

        def runner(stop_event, heartbeat):
            while not stop_event.is_set():
                heartbeat()
                stop_event.wait(0.01)

        worker = ThreadedWorker("w", runner, clock=clock)
        worker.start()
        try:
            time.sleep(0.05)
            health = worker.health(clock.now(), 10)
            self.assertTrue(health.ok, health)
            self.assertTrue(health.alive)
        finally:
            worker.stop(2)
        health = worker.health(clock.now(), 10)
        self.assertFalse(health.alive)

    def test_exception_is_propagated_in_health(self) -> None:
        clock = FakeClock(100.0)

        def runner(stop_event, heartbeat):
            raise RuntimeError("boom")

        worker = ThreadedWorker("w", runner, clock=clock)
        worker.start()
        for _ in range(100):
            health = worker.health(clock.now(), 10)
            if not health.alive:
                break
            time.sleep(0.01)
        self.assertFalse(health.ok)
        self.assertIn("boom", health.exception or "")
        worker.stop(1)

    def test_missed_heartbeat_is_unhealthy(self) -> None:
        clock = FakeClock(100.0)
        release = threading.Event()

        def runner(stop_event, heartbeat):
            heartbeat()
            release.wait(2)

        worker = ThreadedWorker("w", runner, clock=clock)
        worker.start()
        try:
            health = worker.health(clock.now() + 60, 10)
            self.assertFalse(health.ok)
            self.assertIn("heartbeat missed", health.detail)
        finally:
            release.set()
            worker.stop(2)


class SupervisorTests(unittest.TestCase):
    def supervisor(self, *factories):
        clock = FakeClock(100.0)
        mapping = {factory.name: factory for factory in factories}
        return clock, Supervisor(clock, mapping, heartbeat_timeout_s=10)

    def test_start_stop_and_health(self) -> None:
        clock = FakeClock(100.0)
        factory = FakeFactory(clock, "a")
        supervisor = Supervisor(clock, {"a": factory}, heartbeat_timeout_s=10)
        supervisor.start("a")
        self.assertEqual(supervisor.instances["a"].starts, 1)
        self.assertTrue(supervisor.health()[0].ok)
        result = supervisor.stop_all(2)
        self.assertTrue(result.all_stopped)
        self.assertFalse(result.overlapping)

    def test_overlapping_restart_is_refused(self) -> None:
        clock = FakeClock(100.0)
        factory = FakeFactory(clock, "a", ignore_stop=True)
        supervisor = Supervisor(clock, {"a": factory}, heartbeat_timeout_s=10)
        supervisor.start("a")
        with self.assertRaises(WorkerError):
            supervisor.start("a")
        self.assertTrue(supervisor.overlap_detected)
        result = supervisor.stop_all(1)
        self.assertFalse(result.all_stopped)
        self.assertTrue(result.overlapping)

    def test_suspend_only_stops_suspendable_workers(self) -> None:
        clock = FakeClock(100.0)
        a = FakeFactory(clock, "a")
        b = FakeFactory(clock, "b")
        supervisor = Supervisor(clock, {"a": a, "b": b}, heartbeat_timeout_s=10)
        supervisor.start("a")
        # Replace b with a non-suspendable fake
        non_susp = FakeWorker("b", clock)
        non_susp.suspendable = False
        factory_b = lambda: non_susp  # noqa: E731
        supervisor.factories["b"] = factory_b
        supervisor.start("b")
        suspended = supervisor.suspend()
        self.assertEqual(suspended, ["a"])
        self.assertFalse(a.latest.alive)
        self.assertNotIn("a", supervisor.instances)
        self.assertTrue(supervisor.instances["b"].alive)


class ForwardingWorkerTests(unittest.TestCase):
    def test_detects_missing_forwarding_and_rule(self) -> None:
        clock = FakeClock(100.0)
        host = FakeHost(forwarding=1, rules={("nat", "POSTROUTING"): ["-o wlan0 -j MASQUERADE"]})
        worker = ForwardingMaintenanceWorker(
            "forwarding",
            host,
            [("nat", "POSTROUTING", "-o wlan0 -j MASQUERADE")],
            clock,
            required_forwarding=True,
        )
        worker.start()
        self.assertTrue(worker.health(clock.now(), 10).ok)
        host.forwarding = 0
        health = worker.health(clock.now(), 10)
        self.assertFalse(health.ok)
        self.assertIn("forwarding", health.detail)
        host.forwarding = 1
        host.rules[("nat", "POSTROUTING")] = []
        health = worker.health(clock.now(), 10)
        self.assertFalse(health.ok)
        self.assertIn("rule missing", health.detail)


class DnsAnswerTests(unittest.TestCase):
    def test_a_always_returns_kali_ipv4(self) -> None:
        self.assertEqual(select_dns_answer(1, "10.0.0.3"), ("A", "10.0.0.3"))

    def test_aaaa_returns_ipv6_when_present_else_nodata(self) -> None:
        self.assertEqual(
            select_dns_answer(28, "10.0.0.3", "2001:db8::3"),
            ("AAAA", "2001:db8::3"),
        )
        self.assertEqual(
            select_dns_answer(28, "10.0.0.3", ""), ("NODATA", "")
        )

    def test_other_qtypes_are_not_spoofed(self) -> None:
        self.assertIsNone(select_dns_answer(15, "10.0.0.3", "2001:db8::3"))


class StripListenerTests(unittest.TestCase):
    def test_bind_listener_dual_stack_or_ipv4(self) -> None:
        sock = _bind_listener("0.0.0.0", 0)
        try:
            self.assertIn(sock.family, (socket.AF_INET, socket.AF_INET6))
        finally:
            sock.close()
        sock6 = _bind_listener("::", 0)
        try:
            self.assertEqual(sock6.family, socket.AF_INET6)
        finally:
            sock6.close()


if __name__ == "__main__":
    unittest.main()
