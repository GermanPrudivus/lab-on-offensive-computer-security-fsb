from __future__ import annotations

import unittest

from attack.observe import (
    ForwardingVerdictStatus,
    ObservationStore,
    aggregate_verdicts,
)

from .helpers import ATTACKER_MAC, ENROLLED_MAC, IFACE, PHONE_IP, observation

NOW = 1_700_000_000.0


def store() -> ObservationStore:
    return ObservationStore(
        own_ips={"192.168.48.10"},
        own_macs={ATTACKER_MAC},
        max_records=5,
        retention_s=300,
        window_s=60,
        correlation_window_s=2,
    )


class ObservationTests(unittest.TestCase):
    def test_maintenance_traffic_is_excluded(self) -> None:
        observations = store()
        self.assertFalse(
            observations.observe(
                observation(NOW, src_ip="192.168.48.10", dst_ip="203.0.113.10"), PHONE_IP
            )
        )
        self.assertFalse(
            observations.observe(
                observation(
                    NOW,
                    src_ip="192.168.48.99",
                    src_mac=ATTACKER_MAC,
                    dst_mac=ATTACKER_MAC,
                ),
                PHONE_IP,
            )
        )
        self.assertEqual(len(observations), 0)
        self.assertEqual(observations.excluded, 2)

    def test_forwarded_copy_with_our_mac_is_evidence(self) -> None:
        observations = store()
        self.assertTrue(
            observations.observe(
                observation(
                    NOW,
                    src_ip=PHONE_IP,
                    src_mac=ATTACKER_MAC,
                    dst_mac="02:00:00:00:00:fe",
                    forwarded=True,
                ),
                PHONE_IP,
            )
        )

    def test_correlated_inbound_and_forwarded_is_forwarding(self) -> None:
        observations = store()
        observations.observe(observation(NOW, sport=40000, dport=443), PHONE_IP)
        observations.observe(
            observation(
                NOW + 0.5,
                sport=40000,
                dport=443,
                src_mac=ATTACKER_MAC,
                dst_mac="02:00:00:00:00:fe",
                forwarded=True,
            ),
            PHONE_IP,
        )
        verdict = observations.verdict(NOW + 3, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.FORWARDING)
        self.assertEqual(verdict.forwarded_count, 1)
        self.assertEqual(verdict.last_seen_age_s, 2.5)


    def test_post_masquerade_forwarded_copy_correlates(self) -> None:
        observations = store()
        observations.set_local_subnet("192.168.48.0/22")
        observations.observe(observation(NOW, sport=40000, dport=443), {PHONE_IP})
        # After MASQUERADE the forwarded copy has Kali's source IP; correlate
        # it by the external flow tuple.
        observations.observe(
            observation(
                NOW + 0.5,
                src_ip="192.168.48.10",
                src_mac=ATTACKER_MAC,
                dst_mac="02:00:00:00:00:fe",
                sport=40000,
                dport=443,
                forwarded=True,
            ),
            {PHONE_IP},
        )
        verdict = observations.verdict(NOW + 3, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.FORWARDING)
        self.assertEqual(verdict.forwarded_count, 1)

    def test_own_maintenance_outbound_is_not_forwarding_evidence(self) -> None:
        observations = store()
        observations.set_local_subnet("192.168.48.0/22")
        for index in range(3):
            observations.observe(
                observation(NOW + index * 0.1, sport=40000 + index, dport=443),
                {PHONE_IP},
            )
        observations.observe(
            observation(
                NOW + 0.5,
                src_ip="192.168.48.10",
                dst_ip="203.0.113.99",
                src_mac=ATTACKER_MAC,
                dst_mac="02:00:00:00:00:fe",
                sport=55555,
                dport=8899,
                forwarded=True,
            ),
            {PHONE_IP},
        )
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.DEGRADED)

    def test_local_broadcast_multicast_and_own_traffic_are_ignored(self) -> None:
        observations = store()
        observations.set_local_subnet("192.168.48.0/22")
        self.assertFalse(
            observations.observe(
                observation(NOW, dst_ip="192.168.48.20"), {PHONE_IP}
            )
        )
        self.assertFalse(
            observations.observe(
                observation(
                    NOW, dst_ip="192.168.48.10", src_mac=ENROLLED_MAC,
                    dst_mac=ATTACKER_MAC,
                ),
                {PHONE_IP},
            )
        )
        self.assertFalse(
            observations.observe(
                observation(
                    NOW, dst_ip="255.255.255.255", proto="udp", sport=68, dport=68
                ),
                {PHONE_IP},
            )
        )
        self.assertFalse(
            observations.observe(
                observation(
                    NOW, dst_ip="224.0.0.251", proto="udp", sport=5353, dport=5353
                ),
                {PHONE_IP},
            )
        )
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)


    def test_target_frame_not_addressed_to_kali_is_not_inbound(self) -> None:
        observations = store()
        observations.set_local_subnet("192.168.48.0/22")
        self.assertFalse(
            observations.observe(
                observation(
                    NOW,
                    src_mac=ENROLLED_MAC,
                    dst_mac="02:00:00:00:00:fe",
                ),
                {PHONE_IP},
            )
        )
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)

    def test_forwarded_copy_with_remapped_port_and_reordered_capture(self) -> None:
        observations = store()
        observations.set_local_subnet("192.168.48.0/22")
        observations.observe(observation(NOW, sport=40000, dport=443), {PHONE_IP})
        observations.observe(
            observation(
                NOW - 0.1,
                src_ip="192.168.48.10",
                src_mac=ATTACKER_MAC,
                dst_mac="02:00:00:00:00:fe",
                sport=55555,
                dport=443,
                forwarded=True,
            ),
            {PHONE_IP},
        )
        verdict = observations.verdict(NOW + 3, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.FORWARDING)

    def test_silence_is_idle_not_success(self) -> None:
        verdict = store().verdict(NOW, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)
        self.assertIsNone(verdict.last_seen_age_s)
        self.assertIn("silence", verdict.detail)

    def test_pending_inbound_without_forwarded_copy_is_not_degraded_yet(self) -> None:
        observations = store()
        observations.observe(observation(NOW), {PHONE_IP})
        verdict = observations.verdict(NOW + 1, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)
        self.assertIn("awaiting", verdict.detail)

    def test_unforwarded_settled_traffic_is_degraded(self) -> None:
        observations = store()
        for index in range(3):
            observations.observe(
                observation(NOW + index * 0.1, sport=41000 + index), {PHONE_IP}
            )
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.DEGRADED)
        self.assertIn("not forwarded", verdict.detail)

    def test_single_transient_unforwarded_packet_is_not_degraded(self) -> None:
        observations = store()
        observations.observe(observation(NOW), {PHONE_IP})
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)
        self.assertIn("below transient threshold", verdict.detail)

    def test_forwarded_on_unexpected_interface_is_degraded(self) -> None:
        observations = store()
        observations.observe(observation(NOW, sport=40000), PHONE_IP)
        observations.observe(
            observation(
                NOW + 0.2,
                sport=40000,
                interface="eth9",
                src_mac=ATTACKER_MAC,
                forwarded=True,
            ),
            PHONE_IP,
        )
        verdict = observations.verdict(NOW + 3, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.DEGRADED)
        self.assertIn("unexpected interface", verdict.detail)

    def test_dns_and_http_interception_is_not_a_forwarding_failure(self) -> None:
        observations = store()
        observations.observe(
            observation(NOW, proto="udp", dport=53, sport=50000), {PHONE_IP}
        )
        observations.observe(
            observation(NOW, proto="tcp", dport=80, sport=50001), {PHONE_IP}
        )
        self.assertEqual(len(observations), 0)
        self.assertEqual(observations.intercepted, 2)
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)

    def test_other_ip_traffic_not_forwarded_is_still_degraded(self) -> None:
        observations = store()
        for index in range(3):
            observations.observe(
                observation(NOW + index * 0.1, proto="tcp", dport=443, sport=50002 + index),
                {PHONE_IP},
            )
        verdict = observations.verdict(NOW + 10, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.DEGRADED)

    def test_retention_and_capacity_are_bounded(self) -> None:
        observations = store()
        for index in range(10):
            observations.observe(observation(NOW + index, sport=10000 + index), PHONE_IP)
        self.assertLessEqual(len(observations), 5)
        verdict = observations.verdict(NOW + 400, PHONE_IP, IFACE)
        self.assertEqual(verdict.status, ForwardingVerdictStatus.IDLE)
        self.assertLessEqual(len(observations), 5)


if __name__ == "__main__":
    unittest.main()
