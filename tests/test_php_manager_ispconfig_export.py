"""Tests for the sanitized, read-only ISPConfig export."""

import json
import unittest

from libs.app.php_manager.ispconfig_export import (
    ISPConfigExportBlocked,
    build_ispconfig_export,
)


def _inventory():
    return {
        "ispconfig": {
            "state": "confirmed-present",
            "web_pool_usage": {
                "state": "not_collected",
                "reason": "no_authorized_read_only_provider",
            },
        },
        "installations": [
            {
                "sapi": "cli",
                "status": "observed",
                "version": "8.5.3",
                "binary": "/usr/bin/php8.5",
                "canonical_binary": "/usr/bin/php8.5",
                "provenance": "sury",
                "ini": {
                    "Loaded Configuration File": "/etc/php/8.5/cli/php.ini",
                    "Scan for additional .ini files in": "/etc/php/8.5/cli/conf.d",
                },
            }
        ],
        "services": [
            {
                "unit": "php8.5-fpm.service",
                "path": "/lib/systemd/system/php8.5-fpm.service",
                "canonical_path": "/lib/systemd/system/php8.5-fpm.service",
                "php_version": "8.5",
                "state": "active",
                "state_source": "systemd_show",
                "systemd_observation": {
                    "load_state": "loaded",
                    "active_state": "active",
                    "sub_state": "running",
                    "fragment_path": "/lib/systemd/system/php8.5-fpm.service",
                },
            }
        ],
        "pools": [
            {
                "name": "www",
                "config": "/etc/php/8.5/fpm/pool.d/www.conf",
                "canonical_config": "/etc/php/8.5/fpm/pool.d/www.conf",
                "php_version": "8.5",
                "management_owner": "unknown",
                "ownership_evidence": "no_explicit_owner_evidence",
                "listen": {
                    "state": "observed",
                    "kind": "unix_socket",
                    "path": "/run/php/php8.5-fpm.sock",
                },
            }
        ],
    }


class ISPConfigExportTests(unittest.TestCase):
    def test_export_is_read_only_and_does_not_infer_zero_usage(self):
        export = build_ispconfig_export(_inventory(), "8.5")
        self.assertEqual(export["schema"], "phpsys-ispconfig-export/v1")
        self.assertTrue(export["read_only"])
        self.assertFalse(export["apply_supported"])
        self.assertFalse(export["writes_performed"])
        self.assertFalse(export["dbispconfig_access"])
        self.assertEqual(export["mapping"], {"state": "not_collected"})
        self.assertEqual(export["pools"][0]["listen"]["path"], "/run/php/php8.5-fpm.sock")
        self.assertNotIn("web_count", export["mapping"])
        self.assertNotIn("www.conf content", json.dumps(export))

    def test_authorized_mapping_is_preserved_without_db_access(self):
        export = build_ispconfig_export(
            _inventory(),
            "8.5",
            {"state": "confirmed", "server_php_id": 21, "web_count": 4},
        )
        self.assertEqual(
            export["mapping"],
            {"state": "confirmed", "server_php_id": 21, "web_count": 4},
        )
        self.assertEqual(export["mapping_proof"], "server_php_id_web_count_confirmed")

    def test_unknown_or_absent_ispconfig_blocks_export(self):
        for state in ("confirmed-absent", "unknown"):
            with self.subTest(state=state):
                inventory = _inventory()
                inventory["ispconfig"]["state"] = state
                with self.assertRaises(ISPConfigExportBlocked):
                    build_ispconfig_export(inventory, "8.5")

    def test_missing_pool_socket_blocks_export(self):
        inventory = _inventory()
        inventory["pools"][0]["listen"] = {"state": "not_observed"}
        with self.assertRaises(ISPConfigExportBlocked):
            build_ispconfig_export(inventory, "8.5")


if __name__ == "__main__":
    unittest.main()
