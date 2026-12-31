import unittest

from libs.app.hub.schema import (
    load_migrations,
    split_migration_statements,
    table_identifier,
)
from libs.app.hub.settings import HubSettings


class HubSchemaTests(unittest.TestCase):
    def setUp(self):
        self.settings = HubSettings(
            enabled=True,
            host="db.internal.example",
            port=3306,
            user="sysapps",
            password="secret",
            database="sys_apps",
            prefix="hub_",
            connect_timeout=3,
            auto_sync=True,
        )

    def test_migrations_use_only_validated_prefix_placeholder(self):
        migrations = load_migrations()
        self.assertEqual([item.version for item in migrations], list(range(1, 19)))
        initial = migrations[0].render(self.settings.prefix)
        disks = migrations[1].render(self.settings.prefix)
        service_host = migrations[2].render(self.settings.prefix)
        metadata = migrations[3].render(self.settings.prefix)
        groups = migrations[4].render(self.settings.prefix)
        firewall = migrations[5].render(self.settings.prefix)
        firewall_ports = migrations[6].render(self.settings.prefix)
        firewall_vpn = migrations[7].render(self.settings.prefix)
        firewall_order = migrations[8].render(self.settings.prefix)
        firewall_state = migrations[9].render(self.settings.prefix)
        ssh_security = migrations[10].render(self.settings.prefix)
        policy_decisions = migrations[11].render(self.settings.prefix)
        network_lists = migrations[12].render(self.settings.prefix)
        managed_profiles = migrations[13].render(self.settings.prefix)
        break_glass = migrations[14].render(self.settings.prefix)
        memberships = migrations[15].render(self.settings.prefix)
        self.assertEqual(len(memberships), 2)
        self.assertIn("PRIMARY KEY (`host_id`, `group_id`)", memberships[0])
        self.assertIn("INSERT IGNORE INTO `hub_host_group_memberships`", memberships[1])
        self.assertIn('ADD COLUMN `src_ports`', firewall_ports[0])
        self.assertIn('ADD COLUMN `dst_ports`', firewall_ports[0])
        self.assertEqual(len(firewall_vpn), 2)
        self.assertIn(
            "CREATE TABLE IF NOT EXISTS `hub_firewall_vpn_servers`",
            firewall_vpn[0],
        )
        self.assertIn(
            "ADD COLUMN `vpn_server_uid` CHAR(32) NULL",
            firewall_vpn[1],
        )
        self.assertEqual(len(firewall_order), 1)
        self.assertIn("ADD COLUMN `position` INT UNSIGNED", firewall_order[0])
        self.assertEqual(len(firewall_state), 3)
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_firewall_policy_meta`", firewall_state[0])
        self.assertIn("INSERT IGNORE INTO `hub_firewall_policy_meta`", firewall_state[1])
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_firewall_policy_host_state`", firewall_state[2])
        self.assertIn("`desired_hash` CHAR(64)", firewall_state[2])
        self.assertIn("`delivered_hash` CHAR(64)", firewall_state[2])
        self.assertIn("`applied_hash` CHAR(64)", firewall_state[2])
        self.assertEqual(len(ssh_security), 1)
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_ssh_security_accounts`", ssh_security[0])
        self.assertIn("`username` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL", ssh_security[0])
        self.assertIn("`risk` VARCHAR(8) NOT NULL", ssh_security[0])
        self.assertNotIn("password_hash", ssh_security[0])
        self.assertNotIn("totp_secret", ssh_security[0])
        self.assertEqual(len(policy_decisions), 1)
        self.assertIn(
            "CREATE TABLE IF NOT EXISTS `hub_policy_host_decisions`",
            policy_decisions[0],
        )
        self.assertIn("PRIMARY KEY (`policy_key`, `host_id`)", policy_decisions[0])
        self.assertEqual(len(network_lists), 3)
        self.assertIn(
            "CREATE TABLE IF NOT EXISTS `hub_network_lists_meta`",
            network_lists[0],
        )
        self.assertIn(
            "INSERT IGNORE INTO `hub_network_lists_meta`",
            network_lists[1],
        )
        self.assertIn(
            "CREATE TABLE IF NOT EXISTS `hub_network_lists`",
            network_lists[2],
        )
        self.assertEqual(len(managed_profiles), 3)
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_managed_user_profiles`", managed_profiles[0])
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_managed_user_profile_revisions`", managed_profiles[1])
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_managed_user_profile_hosts`", managed_profiles[2])
        self.assertIn("`state_sha256` CHAR(64)", managed_profiles[1])
        self.assertIn("`cached_profile_key` VARCHAR(63)", managed_profiles[2])
        self.assertIn("`cached_revision` BIGINT UNSIGNED", managed_profiles[2])
        self.assertIn("`cached_sha256` CHAR(64)", managed_profiles[2])
        self.assertIn("`audit_error` VARCHAR(255)", managed_profiles[2])
        self.assertNotIn("password_hash", "\n".join(managed_profiles))
        self.assertNotIn("totp_secret", "\n".join(managed_profiles))
        self.assertEqual(len(break_glass), 2)
        self.assertIn(
            "CREATE TABLE IF NOT EXISTS `hub_break_glass_grants`",
            break_glass[0],
        )
        self.assertIn(
            "CREATE TABLE IF NOT EXISTS `hub_break_glass_grant_targets`",
            break_glass[1],
        )
        self.assertIn("`target_snapshot_sha256` CHAR(64)", break_glass[0])
        self.assertIn("`public_key` TEXT NOT NULL", break_glass[0])
        self.assertNotIn("private_key", "\n".join(break_glass))
        self.assertEqual(len(initial), 7)
        self.assertEqual(len(disks), 2)
        self.assertEqual(len(service_host), 1)
        self.assertEqual(len(metadata), 1)
        self.assertEqual(len(groups), 2)
        self.assertEqual(len(firewall), 1)
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_firewall_rules`", firewall[0])
        self.assertIn("`target_kind` VARCHAR(16) NOT NULL", firewall[0])
        self.assertIn("`origin` VARCHAR(16) NOT NULL", firewall[0])
        self.assertIn("FOREIGN KEY (`host_id`) REFERENCES `hub_hosts`", firewall[0])
        self.assertIn("FOREIGN KEY (`group_id`) REFERENCES `hub_host_groups`", firewall[0])
        self.assertIn("CREATE TABLE IF NOT EXISTS `hub_host_groups`", groups[0])
        self.assertIn("`id` INT UNSIGNED", groups[0])
        self.assertIn("UNIQUE KEY `uq_host_groups_code`", groups[0])
        self.assertIn("ADD COLUMN `group_id` INT UNSIGNED NULL DEFAULT NULL", groups[1])
        self.assertIn("ON DELETE SET NULL", groups[1])
        self.assertIn("USER-OWNED", groups[1])
        self.assertIn("`name` VARCHAR(255) NULL", metadata[0])
        self.assertIn("`description` TEXT NULL", metadata[0])
        self.assertIn("`auto_sync_enabled` TINYINT(1) NULL", metadata[0])
        self.assertIn("Never synchronized or overwritten", metadata[0])
        self.assertTrue(any("`hub_hosts`" in item for item in initial))
        self.assertTrue(any("`hub_disks`" in item for item in disks))
        self.assertTrue(any("`hub_host_disks`" in item for item in disks))
        self.assertTrue(any("UNIQUE KEY `uq_host_disk` (`disk_id`)" in item for item in disks))
        self.assertTrue(any("`service_host` VARCHAR(255)" in item for item in service_host))
        self.assertTrue(any("`idx_hosts_service_host`" in item for item in service_host))
        self.assertTrue(
            all(
                "{{PREFIX}}" not in statement
                for migration in migrations
                for statement in migration.render(self.settings.prefix)
            )
        )

    def test_only_known_additive_migrations_005_to_016_may_be_pending(self):
        from libs.app.hub.schema import HubSchemaManager

        class Cursor:
            def __init__(self, checksums):
                self.checksums = checksums

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                self.sql = sql

            def fetchone(self):
                return (1,)

            def fetchall(self):
                return sorted(self.checksums.items())

        class Connection:
            def __init__(self, checksums):
                self.checksums = checksums

            def cursor(self):
                return Cursor(self.checksums)

        manager = HubSchemaManager(self.settings)
        known = {m.version: m.checksum for m in manager.migrations}
        pending_005_006 = manager.check(Connection({
            k: v for k, v in known.items() if k <= 4
        }))
        self.assertTrue(pending_005_006.current)
        self.assertEqual(
            (pending_005_006.current_version, pending_005_006.latest_version),
            (4, 18),
        )
        pending_006 = manager.check(Connection({
            k: v for k, v in known.items() if k <= 5
        }))
        self.assertTrue(pending_006.current)
        self.assertEqual((pending_006.current_version, pending_006.latest_version), (5, 18))

        missing_mandatory_004 = manager.check(Connection({
            k: v for k, v in known.items() if k <= 3
        }))
        self.assertFalse(missing_mandatory_004.current)

        unexpected_future = manager.check(Connection({
            **known, 19: "0" * 64
        }))
        self.assertFalse(unexpected_future.current)
        self.assertIn("Unsupported schema migrations", unexpected_future.error)

        corrupted_checksum = manager.check(Connection({
            **known, 6: "0" * 64
        }))
        self.assertFalse(corrupted_checksum.current)
        self.assertIn("Checksum mismatch", corrupted_checksum.error)

    def test_target_contract_checks_same_ledger_without_any_writes(self):
        from unittest.mock import MagicMock
        from libs.app.hub.schema import HubSchemaManager, HubSchemaContract

        manager = HubSchemaManager(self.settings)
        contract = manager.contract
        known = {m.version: m.checksum for m in contract.migrations}
        cursor = MagicMock()
        connection = MagicMock()
        connection.cursor.return_value.__enter__.return_value = cursor
        cursor.fetchone.return_value = (1,)
        for version in (13, 16, 17, 18):
            cursor.reset_mock()
            cursor.fetchone.return_value = (1,)
            cursor.fetchall.return_value = [
                (k, v) for k, v in known.items() if k <= version
            ]
            self.assertTrue(manager.check_candidate(connection, contract).current)
            self.assertEqual(cursor.execute.call_count, 2)
            self.assertTrue(all(call.args[0].startswith("SELECT ")
                                for call in cursor.execute.call_args_list))
        connection.commit.assert_not_called()
        connection.rollback.assert_not_called()
        self.assertFalse(contract.check_applied(None).current)
        self.assertFalse(contract.check_applied({k: v for k, v in known.items() if k <= 3}).current)
        self.assertFalse(contract.check_applied({**known, 19: "0" * 64}).current)
        self.assertFalse(contract.check_applied({**known, 13: "0" * 64}).current)
        self.assertFalse(contract.check_applied({k: v for k, v in known.items() if k != 13}).current)
        stricter = HubSchemaContract.from_policy(
            manager.migrations,
            '{"format":1,"required":[1,2,3,4,16],'
            '"optional":[5,6,7,8,9,10,11,12,13,14,15,17,18]}',
        )
        self.assertFalse(stricter.check_applied({k: v for k, v in known.items() if k <= 13}).current)
        self.assertTrue(stricter.check_applied(known).current)

    def test_scheduled_compatibility_blocks_unavailable_or_incompatible_hub(self):
        from dataclasses import replace
        from pathlib import Path
        from unittest.mock import MagicMock, patch
        from libs.app.hub.release_compatibility import (
            verify_target_hub_compatibility, ReleaseCompatibilityError,
        )
        from libs.app.hub.schema import load_schema_contract

        contract = load_schema_contract()
        known = {m.version: m.checksum for m in contract.migrations}
        connection = MagicMock()
        cursor = connection.cursor.return_value.__enter__.return_value
        cursor.fetchone.return_value = (1,)
        with patch(
            "libs.app.hub.release_compatibility.read_target_hub_contract", return_value=contract
        ), patch("libs.app.hub.settings.HubSettings.from_cfg", return_value=self.settings), patch(
            "libs.app.hub.database.HubDatabase.connect"
        ) as connect:
            connect.return_value.__enter__.return_value = connection
            for version in (13, 16, 17, 18):
                cursor.fetchall.return_value = [(k, v) for k, v in known.items() if k <= version]
                verify_target_hub_compatibility(Path("."), sha="a" * 40, version="2.26.5")
            cursor.fetchall.return_value = [(k, v) for k, v in known.items() if k <= 3]
            with self.assertRaisesRegex(ReleaseCompatibilityError, "incompatible"):
                verify_target_hub_compatibility(Path("."), sha="a" * 40, version="2.26.5")
            connect.side_effect = RuntimeError("private connection details")
            with self.assertRaisesRegex(ReleaseCompatibilityError, "^Cannot verify current Hub schema.$"):
                verify_target_hub_compatibility(Path("."), sha="a" * 40, version="2.26.5")
            connection.commit.assert_not_called()
            connection.rollback.assert_not_called()
            self.assertTrue(all(call.args[0].startswith("SELECT ") for call in cursor.execute.call_args_list))

        with patch(
            "libs.app.hub.release_compatibility.read_target_hub_contract", return_value=contract
        ), patch(
            "libs.app.hub.settings.HubSettings.from_cfg", return_value=replace(self.settings, enabled=False)
        ), patch("libs.app.hub.database.HubDatabase.connect") as connect:
            verify_target_hub_compatibility(Path("."), sha="a" * 40, version="2.26.5")
            connect.assert_not_called()

    def test_migration_policy_must_classify_every_version_once(self):
        from libs.app.hub.schema import HubSchemaContract, parse_migration_sources
        migrations = parse_migration_sources({
            "001_initial.sql": "SELECT 1;\n",
            "002_optional.sql": "SELECT 2;\n",
        })
        for policy in (
            '{"format":1,"required":[1],"optional":[]}',
            '{"format":1,"required":[1,2],"optional":[2]}',
            '{"format":1,"required":[1,1],"optional":[2]}',
            '{"format":1,"required":[true],"optional":[2]}',
            '{"format":2,"required":[1],"optional":[2]}',
            '{"format":1,"required":[2],"optional":[1]}',
        ):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                HubSchemaContract.from_policy(migrations, policy)
        with self.assertRaises(ValueError):
            parse_migration_sources({"002_gap.sql": "SELECT 2;\n"})

    def test_candidate_contract_comes_from_exact_commit_not_worktree(self):
        import json
        from pathlib import Path
        import subprocess
        import tempfile
        from libs.app.hub.release_compatibility import (
            read_target_hub_contract, ReleaseCompatibilityError,
        )
        from libs.app.hub.schema import load_schema_contract

        contract = load_schema_contract()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", str(root), *args], text=True,
                    stderr=subprocess.DEVNULL,
                ).strip()
            def commit(message):
                git("add", "-A")
                git("-c", "user.name=CI", "-c", "user.email=ci@example.invalid",
                    "-c", "commit.gpgsign=false", "commit", "-m", message)
                return git("rev-parse", "HEAD")

            git("init")
            hub = root / "libs/app/hub"
            migrations = hub / "migrations"
            migrations.mkdir(parents=True)
            for migration in contract.migrations:
                (migrations / migration.filename).write_text(migration.template, encoding="utf-8")
            policy = hub / "schema_policy.json"
            policy.write_text(json.dumps({
                "format": 1,
                "required": sorted({m.version for m in contract.migrations} - contract.optional_versions),
                "optional": sorted(contract.optional_versions),
            }), encoding="utf-8")
            release = root / "release.json"
            release.write_text('{"format":1,"version":"2.26.5"}', encoding="utf-8")
            sha = commit("Candidate")
            expected = {m.version: m.checksum for m in contract.migrations}
            # A malicious or simply dirty worktree cannot change the candidate.
            migration_file = migrations / contract.migrations[0].filename
            migration_file.write_text("SELECT 999;\n", encoding="utf-8")
            actual = read_target_hub_contract(root, sha=sha, version="2.26.5")
            self.assertEqual({m.version: m.checksum for m in actual.migrations}, expected)
            self.assertTrue(actual.check_applied({k: v for k, v in expected.items() if k <= 13}).current)
            self.assertTrue(actual.check_applied(expected).current)
            changed = commit("Changed migration")
            altered = read_target_hub_contract(root, sha=changed, version="2.26.5")
            self.assertFalse(altered.check_applied(expected).current)
            self.assertIn("Checksum mismatch", altered.check_applied(expected).error)
            with self.assertRaises(ReleaseCompatibilityError):
                read_target_hub_contract(root, sha=sha, version="2.26.6")
            with self.assertRaises(ReleaseCompatibilityError):
                read_target_hub_contract(root, sha="HEAD", version="2.26.5")
            policy.unlink()
            no_policy = commit("No policy")
            with self.assertRaises(ReleaseCompatibilityError):
                read_target_hub_contract(root, sha=no_policy, version="2.26.5")
            policy.symlink_to(release)
            symlink = commit("Invalid policy mode")
            with self.assertRaises(ReleaseCompatibilityError):
                read_target_hub_contract(root, sha=symlink, version="2.26.5")
            self.assertEqual(git("rev-parse", "HEAD"), symlink)

    def test_manual_schema_upgrade_warns_before_breaking_legacy_clients(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from libs.app.hub.menu import HubSettingsMenu

        # Existing schema 11 -> 15 must still require the fleet/backup warning.
        status = SimpleNamespace(schema_version=11, latest_schema_version=15)
        with patch("libs.app.hub.menu.confirm", side_effect=[True, False]) as ask, patch(
            "libs.app.hub.menu.hub_runtime.refresh_status", return_value=status
        ), patch("libs.app.hub.menu.hub_runtime.initialize_schema") as apply:
            HubSettingsMenu.initialize_schema(None, None)
            self.assertEqual(ask.call_count, 2)
            apply.assert_not_called()

        with patch("libs.app.hub.menu.confirm", side_effect=[True, True]) as ask, patch(
            "libs.app.hub.menu.hub_runtime.refresh_status", return_value=status
        ), patch(
            "libs.app.hub.menu.hub_runtime.initialize_schema",
            return_value=(True, "schema ready"),
        ) as apply:
            HubSettingsMenu.initialize_schema(None, None)
            self.assertEqual(ask.call_count, 2)
            self.assertIn("11 -> 15", ask.call_args_list[1].args[0])
            apply.assert_called_once_with()

        # Fresh installations have no older fleet to coordinate.
        status = SimpleNamespace(schema_version=0, latest_schema_version=15)
        with patch("libs.app.hub.menu.confirm", return_value=True) as ask, patch(
            "libs.app.hub.menu.hub_runtime.refresh_status", return_value=status
        ), patch(
            "libs.app.hub.menu.hub_runtime.initialize_schema",
            return_value=(True, "schema ready"),
        ):
            HubSettingsMenu.initialize_schema(None, None)
            ask.assert_called_once()

        # An already current DB also needs only the generic confirmation.
        status = SimpleNamespace(schema_version=15, latest_schema_version=15)
        with patch("libs.app.hub.menu.confirm", return_value=True) as ask, patch(
            "libs.app.hub.menu.hub_runtime.refresh_status", return_value=status
        ), patch(
            "libs.app.hub.menu.hub_runtime.initialize_schema",
            return_value=(True, "schema ready"),
        ):
            HubSettingsMenu.initialize_schema(None, None)
            ask.assert_called_once()

    def test_schema_confirmations_fit_the_terminal_after_a_wide_menu(self) -> None:
        from contextlib import redirect_stdout
        from importlib import import_module
        from io import StringIO
        from os import terminal_size
        from types import SimpleNamespace
        from unittest.mock import patch
        from libs.JBLibs import input as ui
        from libs.JBLibs.term import text_remove_terminal_ASCII_ESC
        from libs.app.hub import menu

        status = SimpleNamespace(schema_version=17, latest_schema_version=18)
        for language in ("cs-CZ", "default"):
            labels = import_module(f"libs.app.hub.lng.{language}")
            for columns, warning_rows in ((48, 4), (64, 4), (80, 2), (188, 2)):
                output = StringIO()
                with (
                    self.subTest(language=language, columns=columns),
                    patch.object(menu, "TXT_HUB_SCHEMA_CONFIRM", labels.TXT_HUB_SCHEMA_CONFIRM),
                    patch.object(menu, "TXT_HUB_SCHEMA_FLEET_CONFIRM", labels.TXT_HUB_SCHEMA_FLEET_CONFIRM),
                    patch.object(menu, "get_terminal_size", return_value=terminal_size((columns, 24))),
                    patch.object(ui, "_minMessageWidth", 240),
                    patch.object(ui, "getKey", side_effect=["y", "n"]),
                    patch.object(ui, "print_processing_status"),
                    patch.object(menu.hub_runtime, "refresh_status", return_value=status),
                    patch.object(menu.hub_runtime, "initialize_schema") as apply,
                    redirect_stdout(output),
                ):
                    menu.HubSettingsMenu.initialize_schema(None, None)
                    apply.assert_not_called()
                    lines = text_remove_terminal_ASCII_ESC(output.getvalue()).splitlines()
                    self.assertEqual(len(lines), 6 + warning_rows + 4)
                    self.assertEqual({len(line) for line in lines}, {min(78, columns - 1)})
                    self.assertTrue(all(line.startswith("---") and line.endswith("---") for line in lines))
                    self.assertIn("17 -> 18", lines[7])
                    self.assertIn("zálohu" if language == "cs-CZ" else "backup", lines[-4])

    def test_schema_status_text_exposes_optional_upgrade(self):
        from unittest.mock import patch
        from libs.app.hub import menu as hub_menu
        from libs.app.hub.menu import HubSettingsMenu
        from libs.app.hub.models import HubState, HubStatus

        status = HubStatus(
            HubState.READY,
            "ready",
            schema_version=10,
            latest_schema_version=15,
        )
        with patch.object(hub_menu.hub_runtime, "status", status):
            screen = HubSettingsMenu()
            value = screen._schema_status_text()
            self.assertIn("10 -> 15", value)
            self.assertEqual(screen._status_color(), hub_menu.en_color.BRIGHT_YELLOW)

        status = HubStatus(
            HubState.READY,
            "ready",
            schema_version=15,
            latest_schema_version=15,
        )
        with patch.object(hub_menu.hub_runtime, "status", status):
            screen = HubSettingsMenu()
            self.assertEqual(screen._schema_status_text(), "15")
            self.assertEqual(screen._status_color(), hub_menu.en_color.BRIGHT_GREEN)

    def test_statement_marker_is_explicit(self):
        statements = split_migration_statements(
            "-- heading\n-- statement\nSELECT 1\n-- statement\nSELECT 2"
        )
        self.assertEqual(statements, ("SELECT 1", "SELECT 2"))

    def test_table_identifier_accepts_only_fixed_suffixes(self):
        self.assertEqual(table_identifier(self.settings, "hosts"), "`hub_hosts`")
        self.assertEqual(table_identifier(self.settings, "host_groups"), "`hub_host_groups`")
        self.assertEqual(table_identifier(self.settings, "firewall_rules"), "`hub_firewall_rules`")
        self.assertEqual(
            table_identifier(self.settings, "firewall_vpn_servers"),
            "`hub_firewall_vpn_servers`",
        )
        self.assertEqual(table_identifier(self.settings, "disks"), "`hub_disks`")
        self.assertEqual(
            table_identifier(self.settings, "host_disks"), "`hub_host_disks`"
        )
        self.assertEqual(
            table_identifier(self.settings, "policy_host_decisions"),
            "`hub_policy_host_decisions`",
        )
        self.assertEqual(
            table_identifier(self.settings, "network_lists_meta"),
            "`hub_network_lists_meta`",
        )
        self.assertEqual(
            table_identifier(self.settings, "network_lists"),
            "`hub_network_lists`",
        )
        self.assertEqual(
            table_identifier(self.settings, "break_glass_grants"),
            "`hub_break_glass_grants`",
        )
        self.assertEqual(
            table_identifier(self.settings, "break_glass_grant_targets"),
            "`hub_break_glass_grant_targets`",
        )
        with self.assertRaises(ValueError):
            table_identifier(self.settings, "hosts;DROP TABLE users")


if __name__ == "__main__":
    unittest.main()
