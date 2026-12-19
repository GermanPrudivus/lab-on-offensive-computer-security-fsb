from __future__ import annotations

import unittest

from attack.config import NetworkConfig
from attack.net import (
    NetworkResolver,
    NetworkStatus,
    StaticNetworkProbe,
    neighbor_mac_from_arp_text,
    neighbor_mac_from_ip_json,
    parse_macos_route,
    routable_ipv6,
    snapshot_from_macos,
    snapshots_from_ip_json,
)

from .helpers import snapshot

ROUTES = [
    {"dst": "default", "dev": "wlan0", "gateway": "10.10.4.1", "metric": 600}
]
ADDRS = [
    {
        "ifname": "wlan0",
        "ifindex": 3,
        "address": "02:00:00:00:00:aa",
        "operstate": "UP",
        "addr_info": [{"family": "inet", "local": "10.10.4.9", "prefixlen": 22}],
    }
]


ROUTE_TEXT = """   route to: default
destination: default
       mask: default
    gateway: 192.168.88.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0         0      1500         0
"""

IFCONFIG_TEXT = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
	ether 36:4f:be:9b:f7:22
	inet6 fe80::1058:6718:22c5:79b0%en0 prefixlen 64 secured scopeid 0xb
	inet 192.168.88.230 netmask 0xffffff00 broadcast 192.168.88.255
	nd6 options=201<PERFORMNUD,DAD>
	media: autoselect
	status: active
"""


class MacOSProbeParsingTests(unittest.TestCase):
    def test_route_and_ifconfig_are_parsed(self) -> None:
        self.assertEqual(parse_macos_route(ROUTE_TEXT), ("en0", "192.168.88.1"))
        snap = snapshot_from_macos(ROUTE_TEXT, IFCONFIG_TEXT)
        self.assertIsNotNone(snap)
        self.assertEqual(snap.interface, "en0")
        self.assertEqual(snap.address, "192.168.88.230")
        self.assertEqual(snap.prefixlen, 24)
        self.assertEqual(snap.subnet, "192.168.88.0/24")
        self.assertEqual(snap.gateway, "192.168.88.1")
        self.assertEqual(snap.link_mac, "36:4f:be:9b:f7:22")

    def test_missing_route_or_address_is_ignored(self) -> None:
        self.assertIsNone(parse_macos_route("route to: default"))
        self.assertIsNone(snapshot_from_macos(ROUTE_TEXT, "en0: flags=8863<UP>\n"))


class NetworkParsingTests(unittest.TestCase):
    def test_real_prefix_is_preserved(self) -> None:
        candidates = snapshots_from_ip_json(ROUTES, ADDRS)
        self.assertEqual(len(candidates), 1)
        snap = candidates[0]
        self.assertEqual(snap.prefixlen, 22)
        self.assertEqual(snap.subnet, "10.10.4.0/22")
        self.assertEqual(snap.gateway, "10.10.4.1")
        self.assertEqual(snap.link_mac, "02:00:00:00:00:aa")
        self.assertEqual(snap.ifindex, 3)

    def test_missing_default_route_yields_no_candidates(self) -> None:
        self.assertEqual(snapshots_from_ip_json([], ADDRS), [])

    def test_current_context_includes_link_identity(self) -> None:
        a = snapshot()
        b = snapshot(mac="02:00:00:00:00:ab")
        self.assertTrue(a.same_context(snapshot()))
        self.assertFalse(a.same_context(b))
        self.assertFalse(a.same_context(snapshot(address="10.0.0.5", prefixlen=24)))


class GatewayNeighborTests(unittest.TestCase):
    def test_gateway_mac_from_linux_neighbor_json(self) -> None:
        payload = '[{"dst":"192.168.88.1","lladdr":"aa:bb:cc:dd:ee:ff","state":"REACHABLE"}]'
        self.assertEqual(
            neighbor_mac_from_ip_json(payload, "192.168.88.1"),
            "aa:bb:cc:dd:ee:ff",
        )
        failed = '[{"dst":"192.168.88.1","state":"FAILED"}]'
        self.assertEqual(neighbor_mac_from_ip_json(failed, "192.168.88.1"), "")

    def test_gateway_mac_from_macos_arp_text(self) -> None:
        text = "? (192.168.88.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
        self.assertEqual(
            neighbor_mac_from_arp_text(text, "192.168.88.1"), "aa:bb:cc:dd:ee:ff"
        )
        self.assertEqual(neighbor_mac_from_arp_text("(192.168.88.1) at (incomplete)", "192.168.88.1"), "")


class NetworkResolverTests(unittest.TestCase):
    def resolve(self, candidates, **network_kwargs):
        cfg = NetworkConfig(
            interface=network_kwargs.get("interface", "wlan0"),
            expected_subnet=network_kwargs.get("expected_subnet", "192.168.48.0/22"),
            expected_gateway=network_kwargs.get("expected_gateway"),
        )
        return NetworkResolver(StaticNetworkProbe(candidates), cfg).resolve()

    def test_pins_configured_network(self) -> None:
        result = self.resolve([snapshot()])
        self.assertEqual(result.status, NetworkStatus.PINNED)
        self.assertIsNotNone(result.snapshot)
        self.assertEqual(result.snapshot.subnet, "192.168.48.0/22")

    def test_multiple_default_routes_without_selection_are_ambiguous(self) -> None:
        result = self.resolve(
            [
                snapshot(interface="wlan0", gateway="192.168.48.1"),
                snapshot(
                    interface="tun0",
                    address="10.8.0.2",
                    prefixlen=24,
                    gateway="10.8.0.1",
                    mac="02:00:00:00:00:99",
                ),
            ],
            interface=None,
            expected_subnet=None,
        )
        self.assertEqual(result.status, NetworkStatus.AMBIGUOUS)
        self.assertIn("network.interface", result.reason)

    def test_selected_interface_resolves_competing_routes(self) -> None:
        result = self.resolve(
            [
                snapshot(interface="wlan0", gateway="192.168.48.1"),
                snapshot(
                    interface="tun0",
                    address="10.8.0.2",
                    prefixlen=24,
                    gateway="10.8.0.1",
                    mac="02:00:00:00:00:99",
                ),
            ]
        )
        self.assertEqual(result.status, NetworkStatus.PINNED)
        self.assertEqual(result.snapshot.interface, "wlan0")

    def test_configured_interface_not_active_is_mismatch(self) -> None:
        result = self.resolve([snapshot(interface="eth0")])
        self.assertEqual(result.status, NetworkStatus.MISMATCH)
        self.assertIn("not the active", result.reason)

    def test_expected_subnet_mismatch_is_mismatch(self) -> None:
        result = self.resolve(
            [snapshot(address="10.0.0.5", prefixlen=24)],
            expected_subnet="192.168.48.0/22",
        )
        self.assertEqual(result.status, NetworkStatus.MISMATCH)
        self.assertIn("does not match", result.reason)

    def test_expected_gateway_mismatch_is_mismatch(self) -> None:
        result = self.resolve([snapshot(gateway="192.168.48.254")], expected_gateway="192.168.48.1")
        self.assertEqual(result.status, NetworkStatus.MISMATCH)

    def test_no_network_waits(self) -> None:
        result = self.resolve([])
        self.assertEqual(result.status, NetworkStatus.NONE)
        self.assertIsNone(result.snapshot)

    def test_probe_failure_is_unknown(self) -> None:
        resolver = NetworkResolver(
            StaticNetworkProbe([], error="ip command failed"), NetworkConfig(interface="wlan0")
        )
        result = resolver.resolve()
        self.assertEqual(result.status, NetworkStatus.UNKNOWN)
        self.assertIn("probe failed", result.reason)

    def test_down_interface_is_not_usable(self) -> None:
        result = self.resolve([snapshot(operstate="down")])
        self.assertEqual(result.status, NetworkStatus.NONE)


class IPv6ParsingTests(unittest.TestCase):
    def test_routable_ipv6_skips_link_local_and_prefers_global(self) -> None:
        self.assertEqual(
            routable_ipv6(["fe80::1", "fd00::5", "2001:db8::9"]),
            "2001:db8::9",
        )
        self.assertEqual(routable_ipv6(["fe80::1", "::1"]), "")

    def test_linux_addr_json_captures_ipv6(self) -> None:
        addrs = [dict(ADDRS[0])]
        addrs[0]["addr_info"] = [
            {"family": "inet", "local": "10.10.4.9", "prefixlen": 22},
            {"family": "inet6", "local": "2001:db8::42", "prefixlen": 64},
            {"family": "inet6", "local": "fe80::1", "prefixlen": 64},
        ]
        candidates = snapshots_from_ip_json(ROUTES, addrs)
        self.assertEqual(candidates[0].ipv6_address, "2001:db8::42")

    def test_macos_ifconfig_captures_ipv6(self) -> None:
        text = IFCONFIG_TEXT.replace(
            "inet6 fe80::1058:6718:22c5:79b0%en0 prefixlen 64 secured scopeid 0xb",
            "inet6 fe80::1058:6718:22c5:79b0%en0 prefixlen 64 secured scopeid 0xb\n"
            "\tinet6 2001:db8::99 prefixlen 64 autoconf secured",
        )
        snap = snapshot_from_macos(ROUTE_TEXT, text)
        self.assertEqual(snap.ipv6_address, "2001:db8::99")


if __name__ == "__main__":
    unittest.main()
