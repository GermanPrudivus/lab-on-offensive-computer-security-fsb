from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from attack.config import (
    DiscoveryConfig,
    LabConfig,
    LimitsConfig,
    NetworkConfig,
    AttackConfig,
    build_settings,
    default_settings,
    load_env_file,
)
from attack.errors import ConfigError


class SettingsTests(unittest.TestCase):
    def test_defaults_live_in_code(self) -> None:
        cfg = default_settings()
        self.assertEqual(cfg.lab.domain, "api-lab.tera-finance.io")
        self.assertEqual(cfg.lab.vps_ip, "")  # auto-detected from pinned interface
        self.assertEqual(cfg.lab.ssl_strip_upstream_port, 443)
        self.assertEqual(cfg.workers, ("forwarding", "arp_dns"))
        self.assertEqual(cfg.discovery.max_targets, 32)
        self.assertIsNone(cfg.network.interface)
        self.assertIsNone(cfg.network.expected_subnet)
        self.assertTrue(cfg.paths.state_dir)

    def test_overrides_are_validated(self) -> None:
        cfg = build_settings(
            network=NetworkConfig(interface="wlan0", expected_subnet="10.0.0.0/24"),
            discovery=DiscoveryConfig(max_targets=4, scan_interval_s=5),
            lab=LabConfig(domain="api.lab.test", vps_ip="203.0.113.10"),
            limits=LimitsConfig(max_runtime_s=60),
        )
        self.assertEqual(cfg.network.interface, "wlan0")
        self.assertEqual(cfg.discovery.max_targets, 4)
        self.assertEqual(cfg.limits.max_runtime_s, 60)

    def test_max_targets_cannot_exceed_scan_budget(self) -> None:
        with self.assertRaises(ConfigError):
            build_settings(
                discovery=DiscoveryConfig(max_targets=100, max_scan_hosts=16)
            )

    def test_arp_worker_needs_lab_domain(self) -> None:
        with self.assertRaises(ConfigError):
            build_settings(lab=LabConfig(domain="", vps_ip=""))
        cfg = build_settings(lab=LabConfig(domain="api-lab.tera-finance.io", vps_ip=""))
        self.assertEqual(cfg.lab.vps_ip, "")

    def test_no_configuration_file_is_loaded(self) -> None:
        self.assertFalse(any(hasattr(AttackConfig, name) for name in ("load", "from_file")))

    def test_env_file_sets_values_without_overriding_real_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".env"
            path.write_text(
                "\n".join(
                    [
                        "# lab values",
                        "export ATTACK_DOMAIN=from-file.test",
                        'ATTACK_VPS_IP="203.0.113.99"',
                        "ATTACK_STATE_DIR=/tmp/from-file",
                    ]
                )
            )
            os.environ["ATTACK_DOMAIN"] = "real-env.test"
            try:
                loaded = load_env_file(path)
                self.assertEqual(loaded, path)
                self.assertEqual(os.environ["ATTACK_DOMAIN"], "real-env.test")
                self.assertEqual(os.environ["ATTACK_VPS_IP"], "203.0.113.99")
                self.assertEqual(os.environ["ATTACK_STATE_DIR"], "/tmp/from-file")
            finally:
                os.environ.pop("ATTACK_DOMAIN", None)
                os.environ.pop("ATTACK_VPS_IP", None)
                os.environ.pop("ATTACK_STATE_DIR", None)


if __name__ == "__main__":
    unittest.main()
