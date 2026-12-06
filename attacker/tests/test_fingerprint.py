from __future__ import annotations

import unittest
from unittest.mock import patch

from attack.clock import FakeClock
from attack.net.fingerprint import NmapFingerprinter, parse_nmap_xml

from .helpers import ENROLLED_MAC, PHONE_IP, device

XML = f"""<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="{PHONE_IP}" addrtype="ipv4"/>
    <address addr="{ENROLLED_MAC.upper()}" addrtype="mac"/>
    <hostnames><hostname name="test-phone.lan"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.24"/>
      </port>
      <port protocol="tcp" portid="22"><state state="closed"/></port>
    </ports>
    <os>
      <osmatch name="Apple iOS 17" accuracy="92">
        <osclass vendor="Apple"/>
      </osmatch>
      <osmatch name="Linux 5.X" accuracy="80"/>
    </os>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.48.99" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


class FingerprintTests(unittest.TestCase):
    def test_xml_parser_extracts_heuristic_labels(self) -> None:
        parsed = parse_nmap_xml(XML)
        self.assertEqual(set(parsed), {PHONE_IP})
        result = parsed[PHONE_IP]
        self.assertEqual(result.mac, ENROLLED_MAC)
        self.assertEqual(result.hostname, "test-phone.lan")
        self.assertEqual(result.os_guess, "Apple iOS 17")
        self.assertEqual(result.os_accuracy, 92)
        self.assertEqual(result.vendor, "Apple")
        self.assertEqual(result.open_ports, (443,))
        self.assertIn("https nginx 1.24", result.service_hints)

    def test_missing_nmap_is_reported_without_crashing(self) -> None:
        with patch("attack.net.fingerprint.shutil.which", return_value=None):
            results = NmapFingerprinter(FakeClock()).fingerprint(
                [device(PHONE_IP, mac=ENROLLED_MAC)]
            )
        self.assertEqual(len(results), 1)
        self.assertIn("nmap not installed", results[0].error)
        self.assertEqual(results[0].mac, ENROLLED_MAC)


if __name__ == "__main__":
    unittest.main()
