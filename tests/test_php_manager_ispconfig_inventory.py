"""Regression coverage for the local ISPConfig inventory and exact assignments."""

import subprocess
from unittest import TestCase
from unittest.mock import patch

from libs.app.php_manager import installation_usage, ispconfig_inventory
from libs.app.php_manager.ispconfig_registration import _FIELDS


def _php(ident: str, enabled: str, client: str) -> list[str]:
    return [
        "php", ident, enabled, "/usr/bin/php8.2", "", "", "php8.2-fpm", "/etc/php/8.2/fpm",
        "/etc/php/8.2/fpm/pool.d", "/run/php", f"PHP entry {ident}", client, "100", "NULL",
    ]


def _rows() -> list[list[str]]:
    return [
        _php("13", "y", "0"),
        _php("14", "n", "42"),
        ["web", "11", "first.test", "vhost", "y", "php-fpm", "13"],
        ["web", "12", "second.test", "vhostsubdomain", "n", "php-fpm", "14"],
        ["web", "16", "default.test", "vhost", "y", "php-fpm", "0"],
        ["web", "18", "disabled.test", "vhost", "y", "no", "0"],
        ["db", "31", "11", "99", "db_sample", "y"],
    ]


class ISPConfigInventoryTests(TestCase):
    def test_scoped_snapshot_includes_databases_on_a_different_server(self) -> None:
        php_fields = {"name", "client_id", "sortprio", "php_jk_section", *_FIELDS}
        columns = [("server_php", field) for field in sorted(php_fields)]
        columns += [("web_database", field) for field in sorted(ispconfig_inventory._DB_COLUMNS)]
        result_sql = "\n".join("\t".join(row) for row in _rows())
        fields_sql = "\n".join("\t".join(row) for row in columns)
        with patch.object(ispconfig_inventory, "_local_server_id", return_value=7), \
                patch.object(ispconfig_inventory, "_ispconfig_client", return_value="/usr/bin/mariadb"), \
                patch("libs.app.php_manager.ispconfig_registration.subprocess.run", side_effect=[
                    subprocess.CompletedProcess([], 0, fields_sql, ""),
                    subprocess.CompletedProcess([], 0, result_sql, ""),
                ]) as execute:
            panel = ispconfig_inventory.read_ispconfig_inventory()

        self.assertIsNotNone(panel)
        self.assertEqual(panel.server_id, 7)
        self.assertEqual([row.record_id for row in panel.registrations], [13, 14])
        self.assertEqual(panel.registrations[1].client_id, 42)
        self.assertFalse(panel.registrations[1].active)
        self.assertEqual(panel.websites[-2].registration_id, 0)
        self.assertEqual(panel.websites[-1].php, "no")
        self.assertEqual(panel.websites_for(13)[0].domain, "first.test")
        self.assertEqual(panel.databases_for(11)[0].server_id, 99)
        self.assertEqual(panel.databases_for(12), ())
        sql = execute.call_args.args[0][-1]
        self.assertIn("START TRANSACTION READ ONLY", sql)
        self.assertIn("FROM server_php WHERE server_id = 7", sql)
        self.assertIn("web_domain.domain_id = b.parent_domain_id", sql)
        self.assertIn("web_domain.server_id = 7", sql)
        self.assertNotIn("b.server_id = 7", sql)

    def test_failed_database_projection_keeps_the_other_verified_relations(self) -> None:
        schema = [("web_database", field) for field in sorted(ispconfig_inventory._DB_COLUMNS)]
        rows = _rows()[:-1]
        rows[0][-3:] = ["NULL", "NULL", "NULL"]
        rows[1][-3:] = ["NULL", "NULL", "NULL"]
        with patch.object(ispconfig_inventory, "_local_server_id", return_value=7), \
                patch.object(ispconfig_inventory, "_ispconfig_client", return_value="/usr/bin/mariadb"), \
                patch.object(ispconfig_inventory, "_read_ispconfig", side_effect=[
                    schema, subprocess.CalledProcessError(1, ["mariadb"]), rows,
                ]) as select:
            panel = ispconfig_inventory.read_ispconfig_inventory()
        self.assertIsNotNone(panel)
        self.assertIsNone(panel.registrations[0].client_id)
        self.assertEqual(len(panel.websites), 4)
        self.assertIsNone(panel.databases_for(11))
        self.assertNotIn("FROM web_database b", select.call_args.args[1])

    def test_fpm_display_combines_explicit_assignments_without_loosening_runtime_verification(self) -> None:
        panel = ispconfig_inventory._inventory_from_rows(7, _rows(), with_databases=True)
        inventory = {
            "ispconfig": {"state": "confirmed-present"},
            "installations": [
                {"version": "8.2.37", "sapi": "cli", "status": "observed", "binary": "/usr/bin/php8.2"},
            ],
            "services": [{"php_version": "8.2", "unit": "php8.2-fpm.service"}],
        }
        with patch.object(installation_usage, "read_managed_builds", return_value=()), \
                patch.object(installation_usage, "read_apache_handlers", return_value=None), \
                patch.object(installation_usage, "read_registrations") as fallback:
            usage, = installation_usage.read_installation_usage(inventory, panel)
        fallback.assert_not_called()
        self.assertEqual(usage.registration_counts["fpm"], 2)
        self.assertEqual(usage.configured_website_count("fpm"), 2)
        self.assertEqual([site.domain for site in usage.configured_websites("fpm")],
                         ["first.test", "second.test"])
        self.assertIsNone(usage.configured_website_count("cli"))
        self.assertIsNone(usage.ispconfig_webs_for("fpm"))
        self.assertIsNone(usage.assigned_websites("fpm"))

    def test_incomplete_or_duplicate_catalog_is_not_reported_as_empty(self) -> None:
        rows = _rows()
        for invalid in (
            ["db", "32", "999", "99", "other_db", "y"],
            ["web", "11", "unexpected.test", "vhost", "y", "php-fpm", "13"],
        ):
            with self.subTest(row=invalid), self.assertRaises(ValueError):
                ispconfig_inventory._inventory_from_rows(7, rows + [invalid], with_databases=True)
