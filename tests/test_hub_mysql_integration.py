from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import unittest
from unittest.mock import patch

from libs.app.break_glass import BreakGlassScope
from libs.app.hub.break_glass_admin import (
    BREAK_GLASS_READ_PERMISSION,
    BREAK_GLASS_REVOKE_PERMISSION,
    BREAK_GLASS_WRITE_PERMISSION,
    HubBreakGlassActor,
    HubBreakGlassAdmin,
    HubBreakGlassScopeConflict,
)
from libs.app.hub.database import HubDatabase
from libs.app.hub.host_group_admin import (
    HOST_GROUP_WRITE_PERMISSION, HubHostGroupActor, HubHostGroupAdmin, HubHostGroupConflict,
)
from libs.app.hub.models import (
    HubDisk,
    HubNetworkList,
    HubNetworkListsStatus,
    HubFirewallPolicyActor,
    HubFirewallPolicyStatus,
    HubFirewallPolicyTarget,
    HubFirewallPolicyUpdate,
    HubFirewallRule,
    HubFirewallVpnServer,
    HubHostSnapshot,
    HubManagedUserProfileObservation,
    HubOpenVpnCertificate, HubOpenVpnClient, HubOpenVpnServer,
    HubPhpCatalogStatus,
    HubPhpInventory,
    HubPhpPackage,
    HubPhpRuntime,
    HubProviderSnapshot,
    HubService,
    HubSshSecurityAccount,
    HubState,
)
from libs.app.hub.firewall_policy_admin import (
    HubFirewallPolicyAdmin,
    HubFirewallPolicyRevisionConflict,
)
from libs.app.hub.models import HubCentralFirewallRule
from libs.app.hub.network_lists_store import HubNetworkListsConflict
from libs.app.hub.managed_user_profile_admin import HubManagedUserProfileAdmin
from libs.app.hub.models import HubManagedUserProfileActor
from libs.app.hub.policy_decisions import (
    list_policy_decisions,
    sync_policy_decision,
)
from libs.app.hub.schema import HubSchemaManager, table_identifier
from libs.app.hub.settings import HubSettings
from libs.app.php_manager.extension_templates import ExtensionTemplate, cache_catalog, load_catalog


@unittest.skipUnless(
    os.environ.get("SYSAPPS_TEST_MYSQL") == "1",
    "MariaDB integration environment is not enabled.",
)
class HubMySqlIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.settings = HubSettings(
            enabled=True,
            host=os.environ.get("SYSAPPS_TEST_MYSQL_HOST", "127.0.0.1"),
            port=int(os.environ.get("SYSAPPS_TEST_MYSQL_PORT", "3306")),
            user=os.environ.get("SYSAPPS_TEST_MYSQL_USER", "root"),
            password=os.environ.get("SYSAPPS_TEST_MYSQL_PASSWORD", "root"),
            database=os.environ.get("SYSAPPS_TEST_MYSQL_DATABASE", "sys_apps_ci"),
            prefix="ci_",
            connect_timeout=5,
            auto_sync=True,
        )
        cls.database = HubDatabase(cls.settings)
        with cls.database.connect(include_database=False) as connection:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP DATABASE IF EXISTS `{cls.settings.database}`")
            connection.commit()
        version = cls.database.initialize_or_upgrade_schema()
        if version != 18:
            raise AssertionError(f"Expected schema version 18, got {version}")

    @classmethod
    def tearDownClass(cls) -> None:
        with cls.database.connect(include_database=False) as connection:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP DATABASE IF EXISTS `{cls.settings.database}`")
            connection.commit()

    def test_openvpn_017_to_018_isolation_and_atomic_replacement(self) -> None:
        # Old firewall migrations use database-wide constraint names.
        settings = replace(self.settings, database=f"{self.settings.database}_openvpn")
        db = HubDatabase(settings)
        with db.connect(include_database=False) as connection, connection.cursor() as cursor:
            cursor.execute(f"CREATE DATABASE `{settings.database}`")

        def cleanup() -> None:
            with db.connect(include_database=False) as connection, connection.cursor() as cursor:
                cursor.execute(f"DROP DATABASE `{settings.database}`")

        self.addCleanup(cleanup)
        old = self._historical_schema(settings, 17)
        with db.connect() as connection:
            self.assertEqual(old.apply(connection), 17)
        self.assertTrue(db.check_status().ready)
        first = self._host("vpn-a", "alpha")
        second = self._host("vpn-b", "beta")
        db.sync_core(first)
        self.assertEqual(db.initialize_or_upgrade_schema(), 18)
        self.assertEqual(db.initialize_or_upgrade_schema(), 18)
        with db.connect() as connection:
            self.assertFalse(old.check(connection).current)
        db.sync_core(second)

        now = datetime.now(timezone.utc)
        user = HubOpenVpnClient("Branch", "present", "10.1.0.3", True, ("10.1.0.3", "fd00::3"), (
            HubOpenVpnCertificate("03", "valid", now + timedelta(days=365), None, False),
            HubOpenVpnCertificate("01", "revoked", now + timedelta(days=10), now, True),
        ))
        server = HubOpenVpnServer(
            "openvpn@a.service", True, "10.1.0.0/24", "fd00::/64", "udp", 1194, "subnet",
            "verified", now, "valid", now + timedelta(days=730), "valid", now + timedelta(days=30),
            (user, HubOpenVpnClient("branch", "reserved", "10.1.0.5", False, (), ())),
        )
        other = replace(server, unit="openvpn@b.service", clients=())
        key = "openvpn_inventory"
        snapshot = HubProviderSnapshot(key, key, (server, other), 18)
        for host in (first, second, first):
            self.assertEqual(db.sync_provider(host.machine_id, snapshot).item_count, 2)
        original = db.list_openvpn_inventory()
        self.assertEqual([row.server for row in original], [server, other] * 2)
        self.assertTrue(all(row.sync_ok for row in original))
        empty = replace(snapshot, items=())
        with patch.object(db, "_upsert_source", side_effect=ValueError("injected")):
            with self.assertRaises(RuntimeError):
                db.sync_provider(first.machine_id, empty)
        self.assertEqual(db.list_openvpn_inventory(), original)
        db.record_source_error(first.machine_id, key, "incomplete")
        self.assertEqual([r.sync_ok for r in db.list_openvpn_inventory()], [False, False, True, True])
        offline = replace(user, vpn_ips=(), online=None)
        stale = replace(server, status_state="stale", clients=(offline,))
        db.sync_provider(first.machine_id, replace(snapshot, items=(stale,)))
        current = db.list_openvpn_inventory()
        self.assertEqual([row.server for row in current], [stale, server, other])
        self.assertTrue(current[0].sync_ok)
        db.sync_provider(first.machine_id, empty)
        self.assertEqual(db.list_openvpn_inventory(), original[2:])

    def test_php_inventory_and_catalog_sync(self) -> None:
        host = self._host("machine-php", "host-php")
        peer = self._host("machine-php-peer", "host-php-peer")
        self.database.sync_core(host)
        self.database.sync_core(peer)
        inventory = HubPhpInventory(
            (HubPhpRuntime("8.2.37", "fpm", True),),
            (HubPhpPackage("php8.2-cli", "8.2.22"), HubPhpPackage("php8.3-cli", repository_candidate="8.3.31")),
        )
        self.database.sync_provider(
            host.machine_id, HubProviderSnapshot("php_inventory", "php_inventory", (inventory,), 17),
        )
        observed = next(row for row in self.database.list_php_inventory() if row.host == host.fqdn)
        self.assertEqual(observed.inventory, inventory)
        key = "php_extension_templates"
        def catalog_snapshot(revision: int) -> HubProviderSnapshot:
            return HubProviderSnapshot(key, key, (HubPhpCatalogStatus(revision),), 17)
        template = ExtensionTemplate("WebDebug", ("curl", "xdebug"))
        published = self.database.publish_php_extension_template(template, expected_revision=0, machine_id=host.machine_id)
        self.assertEqual(published.revision, 1)
        self.assertEqual(self.database.sync_provider(host.machine_id, catalog_snapshot(0)).remote_updates, (published,))
        self.assertEqual(self.database.sync_provider(host.machine_id, catalog_snapshot(1)).remote_updates, ())
        peer_before, = self.database.sync_provider(peer.machine_id, catalog_snapshot(0)).remote_updates
        self.assertEqual(peer_before, published)
        with self.assertRaisesRegex(ValueError, "revision conflict"):
            self.database.publish_php_extension_template(
                ExtensionTemplate("WebDebug", ("xdebug",)), expected_revision=0, machine_id=host.machine_id,
            )
        self.assertEqual(self.database.sync_provider(host.machine_id, catalog_snapshot(0)).remote_updates, (published,))


        other = ExtensionTemplate("Other", ("apcu",))
        self.database.publish_php_extension_template(
            other, expected_revision=1, machine_id=host.machine_id, create_only=True,
        )
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.database.publish_php_extension_template(
                other, expected_revision=2, machine_id=host.machine_id, previous_name=template.name,
            )
        renamed = ExtensionTemplate("WebTesting", template.extensions)
        result = self.database.publish_php_extension_template(
            renamed, expected_revision=2, machine_id=host.machine_id, previous_name=template.name,
        )
        self.assertEqual(result.revision, 3)
        self.assertEqual(result.templates, (other, renamed))
        with self.assertRaisesRegex(ValueError, "revision conflict"):
            self.database.publish_php_extension_template(
                renamed, expected_revision=2, machine_id=host.machine_id, previous_name=template.name,
            )
        kept = self.database.publish_php_extension_template(
            renamed, expected_revision=3, machine_id=host.machine_id, previous_name=renamed.name,
        )
        self.assertEqual(kept, result)
        with TemporaryDirectory() as directory:
            cache = Path(directory) / "templates.json"
            cache_catalog(peer_before, cache)
            update, = self.database.sync_provider(
                peer.machine_id, catalog_snapshot(load_catalog(cache).revision),
            ).remote_updates
            cache_catalog(update, cache)
            synced = load_catalog(cache)
            self.assertEqual(synced.revision, 3)
            self.assertEqual(synced.templates, (other, renamed))
            self.assertNotIn(template.name, {row.name for row in synced.templates})
            self.assertEqual(synced, result)
            self.assertEqual(self.database.sync_provider(peer.machine_id, catalog_snapshot(3)).remote_updates, ())

    @staticmethod
    def _historical_schema(settings: HubSettings, version: int) -> HubSchemaManager:
        """Simulate a historical release with one consistent schema contract."""
        contract = HubSchemaManager(settings).contract
        migrations = contract.migrations[:version]
        historical = replace(
            contract,
            migrations=migrations,
            optional_versions=contract.optional_versions & {m.version for m in migrations},
        )
        return HubSchemaManager(settings, contract=historical)

    @staticmethod
    def _host(machine_id: str, hostname: str) -> HubHostSnapshot:
        return HubHostSnapshot(
            machine_id=machine_id,
            hostname=hostname,
            fqdn=f"{hostname}.example.test",
            operating_system="Ubuntu",
            kernel="Linux",
            architecture="x86_64",
            hardware_vendor="CI",
            hardware_model="MariaDB",
            sys_apps_version="2.1.0",
            jblibs_version="1.2.17",
            service_host=f"service.{hostname}.example.test",
        )

    @staticmethod
    def _disk(name: str, updated_at: datetime | None) -> HubDisk:
        return HubDisk(
            ptuuid="abcd-1234",
            device_name="sdb",
            device_path="/dev/sdb",
            display_name=name,
            name_updated_at=updated_at,
            size_bytes=1_000_000,
            device_type="disk",
            partition_count=1,
            mountpoint_count=0,
            is_system_disk=False,
        )

    @staticmethod
    def _catalog_disk(
        ptuuid: str, name: str, updated_at: datetime | None
    ) -> HubDisk:
        return HubDisk(
            ptuuid=ptuuid,
            device_name="",
            device_path="",
            display_name=name,
            name_updated_at=updated_at,
            size_bytes=0,
            device_type="disk",
            partition_count=0,
            mountpoint_count=0,
            is_system_disk=False,
            attached=False,
        )

    def test_managed_user_profile_revision_assignment_and_detach(self) -> None:
        actor = HubManagedUserProfileActor(
            "ci-admin", ("identity.profile.read", "identity.profile.write")
        )
        admin = HubManagedUserProfileAdmin(self.database)
        self.database.sync_core(self._host("profile-host", "profile-host"))
        raw = {
            "format": "jb-desired-state",
            "version": 1,
            "metadata": {
                "kind": "identity.user-template",
                "template_version": 1,
                "name": "alice",
                "portable": True,
            },
            "targets": [{
                "selectors": [{
                    "kind": "device",
                    "value": "__template__:identity.user:alice",
                }],
                "operations": [{
                    "id": "identity.user:alice",
                    "capability": "identity.user",
                    "action": "ensure",
                    "subject": "alice",
                    "params": {
                        "account": {
                            "home": "/home/alice",
                            "shell": "/bin/bash",
                            "primary_group": "alice",
                            "groups": {"mode": "ensure", "ensure": []},
                        },
                        "privilege": {
                            "sudo": True,
                            "sudo_nopasswd_managed": False,
                            "dialout": False,
                        },
                        "password": {
                            "has_password": True,
                            "locked": False,
                            "secret_policy": "keep-local",
                        },
                        "totp": {
                            "mode": "off",
                            "secret_policy": "keep-local",
                            "secret_initialized": False,
                            "secret_safe": False,
                        },
                        "ssh": {
                            "authorized_keys": {"mode": "ensure", "keys": []},
                            "access": {
                                "password": {
                                    "mode": "off", "source_lists": [],
                                    "sources": [], "resolved_sources": [],
                                },
                                "public_key": {
                                    "mode": "any", "source_lists": [],
                                    "sources": [], "resolved_sources": [],
                                },
                                "password_totp": False,
                            },
                        },
                    },
                }],
            }],
            "resources": {},
        }
        revision = admin.put_revision(
            actor, profile_key="admins", document=raw, expected_revision=0
        )
        self.assertEqual(revision.revision, 1)
        same = admin.put_revision(
            actor, profile_key="admins", document=raw, expected_revision=1
        )
        self.assertEqual(same.revision, 1)
        admin.assign_host(
            actor, machine_id="profile-host", profile_key="admins",
            ownership_mode="TEMPLATE-AUDIT",
        )
        state = next(
            item for item in admin.list_host_states(actor)
            if item.machine_id == "profile-host" and item.username == "alice"
        )
        self.assertEqual(state.ownership_mode, "TEMPLATE-AUDIT")
        self.assertEqual(state.desired_revision, 1)
        self.assertEqual(state.desired_sha256, revision.state_sha256)
        self.assertEqual(state.drift_state, "unknown")

        initial_snapshot = HubProviderSnapshot(
            "managed_user_profiles",
            "managed_user_profiles",
            (),
            min_schema_version=14,
        )
        initial = self.database.sync_provider(
            "profile-host",
            initial_snapshot,
        )
        self.assertEqual(len(initial.remote_updates), 1)
        delivered = initial.remote_updates[0]
        self.assertEqual(len(delivered.assignments), 1)
        self.assertEqual(delivered.assignments[0].revision, 1)
        self.database.ack_remote_updates(
            "profile-host",
            initial_snapshot,
            initial.remote_updates,
        )

        cached = next(
            item for item in admin.list_host_states(actor)
            if item.machine_id == "profile-host" and item.username == "alice"
        )
        self.assertEqual(cached.cached_profile_key, "admins")
        self.assertEqual(cached.cached_revision, 1)
        self.assertEqual(cached.cached_sha256, revision.state_sha256)

        observation = HubManagedUserProfileObservation(
            username="alice",
            cached_profile_key="admins",
            cached_revision=1,
            cached_sha256=revision.state_sha256,
            observed_sha256=revision.state_sha256,
        )
        observed_snapshot = HubProviderSnapshot(
            "managed_user_profiles",
            "managed_user_profiles",
            (observation,),
            min_schema_version=14,
        )
        observed = self.database.sync_provider(
            "profile-host",
            observed_snapshot,
        )
        self.assertEqual(observed.remote_updates, ())
        in_sync = next(
            item for item in admin.list_host_states(actor)
            if item.machine_id == "profile-host" and item.username == "alice"
        )
        self.assertEqual(in_sync.drift_state, "in_sync")
        self.assertEqual(in_sync.observed_sha256, revision.state_sha256)

        detach_observation = replace(
            observation,
            detach_requested=True,
        )
        detach_snapshot = HubProviderSnapshot(
            "managed_user_profiles",
            "managed_user_profiles",
            (detach_observation,),
            min_schema_version=14,
        )
        detached_delivery = self.database.sync_provider(
            "profile-host",
            detach_snapshot,
        )
        self.assertEqual(len(detached_delivery.remote_updates), 1)
        self.assertEqual(detached_delivery.remote_updates[0].assignments, ())
        self.database.ack_remote_updates(
            "profile-host",
            detach_snapshot,
            detached_delivery.remote_updates,
        )
        detached = next(
            item for item in admin.list_host_states(actor)
            if item.machine_id == "profile-host" and item.username == "alice"
        )
        self.assertEqual(detached.ownership_mode, "LOCAL")
        self.assertEqual(detached.profile_key, "admins")
        self.assertEqual(detached.desired_revision, 1)
        self.assertEqual(detached.cached_profile_key, "")
        self.assertEqual(detached.cached_revision, 0)
        self.assertEqual(detached.cached_sha256, "")
        self.assertIsNotNone(detached.detached_at)

        admin.assign_host(
            actor,
            machine_id="profile-host",
            profile_key="admins",
            ownership_mode="TEMPLATE-AUDIT",
        )
        admin.detach_host(
            actor,
            machine_id="profile-host",
            username="alice",
        )
        central_detached = next(
            item for item in admin.list_host_states(actor)
            if item.machine_id == "profile-host" and item.username == "alice"
        )
        self.assertEqual(central_detached.ownership_mode, "LOCAL")

    def test_break_glass_scope_snapshot_issue_and_revoke(self) -> None:
        for machine_id in ("bg-a", "bg-b", "bg-c"):
            self.database.sync_core(self._host(machine_id, machine_id))

        hosts = table_identifier(self.settings, "hosts")
        groups = table_identifier(self.settings, "host_groups")
        memberships = table_identifier(self.settings, "host_group_memberships")
        grants = table_identifier(self.settings, "break_glass_grants")
        targets = table_identifier(self.settings, "break_glass_grant_targets")
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"INSERT INTO {groups} (code,name,description) "
                    "VALUES (%s,%s,%s)",
                    ("bg-prod", "BG prod", "break-glass test"),
                )
                group_id = cursor.lastrowid
                cursor.execute(
                    f"INSERT INTO {memberships} (host_id,group_id) "
                    f"SELECT id,%s FROM {hosts} WHERE machine_id IN (%s,%s)",
                    (group_id, "bg-a", "bg-b"),
                )
            connection.commit()

        actor = HubBreakGlassActor(
            "ci-issuer",
            (
                BREAK_GLASS_READ_PERMISSION,
                BREAK_GLASS_WRITE_PERMISSION,
                BREAK_GLASS_REVOKE_PERMISSION,
            ),
        )
        admin = HubBreakGlassAdmin(self.database)
        scope = BreakGlassScope("group", group_code="bg-prod")
        preview = admin.preview_scope(actor, scope)
        self.assertEqual(preview.machine_ids, ("bg-a", "bg-b"))
        self.assertEqual(preview.target_count, 2)

        # Change group membership after confirmation. Issuance must fail rather
        # than silently widen the blast radius.
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"INSERT INTO {memberships} (host_id,group_id) "
                    f"SELECT id,%s FROM {hosts} WHERE machine_id=%s",
                    (group_id, "bg-c"),
                )
            connection.commit()
        with self.assertRaises(HubBreakGlassScopeConflict):
            admin.issue_grant(
                actor,
                scope=scope,
                public_key=(
                    "ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
                    "breakglass@example"
                ),
                source_cidrs=["10.8.88.10/23"],
                reason="CI emergency access",
                ttl_seconds=3600,
                expected_target_sha256=preview.snapshot_sha256,
                confirm_blast_radius=True,
            )
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(f"SELECT COUNT(*) FROM {grants}")
                self.assertEqual(cursor.fetchone()[0], 0)

        confirmed = admin.preview_scope(actor, scope)
        self.assertEqual(
            confirmed.machine_ids,
            ("bg-a", "bg-b", "bg-c"),
        )
        issued_at = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
        with (
            patch.object(admin, "_now", return_value=issued_at),
            patch.object(
                admin,
                "_new_grant_id",
                return_value="123456781234567890abcdef12345678",
            ),
        ):
            issued = admin.issue_grant(
                actor,
                scope=scope,
                public_key=(
                    "ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
                    "breakglass@example"
                ),
                source_cidrs=["10.8.88.10/23"],
                reason="CI emergency access",
                ttl_seconds=3600,
                expected_target_sha256=confirmed.snapshot_sha256,
                confirm_blast_radius=True,
            )

        self.assertEqual(issued.machine_ids, confirmed.machine_ids)
        self.assertEqual(issued.grant.requested_by, "ci-issuer")
        self.assertEqual(
            issued.grant.source_cidrs,
            ("10.8.88.0/23",),
        )
        self.assertEqual(
            issued.grant.expires_at,
            issued_at + timedelta(hours=1),
        )
        audit_rows = admin.list_grants(actor)
        audit = next(
            item for item in audit_rows
            if item.grant_id == issued.grant.grant_id
        )
        self.assertEqual(audit.requested_by, "ci-issuer")
        self.assertEqual(audit.reason, "CI emergency access")
        self.assertEqual(audit.key_fingerprint, issued.grant.key_fingerprint)
        self.assertEqual(audit.source_cidrs, ("10.8.88.0/23",))
        self.assertEqual(
            tuple(item.machine_id for item in audit.targets),
            confirmed.machine_ids,
        )
        self.assertFalse(hasattr(audit, "public_key"))
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT scope_kind,scope_ref,target_count,"
                    "target_snapshot_sha256,revoked_at "
                    f"FROM {grants} WHERE grant_id=%s",
                    (issued.grant.grant_id,),
                )
                self.assertEqual(
                    cursor.fetchone(),
                    (
                        "group",
                        "bg-prod",
                        3,
                        confirmed.snapshot_sha256,
                        None,
                    ),
                )
                cursor.execute(
                    f"SELECT machine_id FROM {targets} "
                    "WHERE grant_id=%s ORDER BY machine_id",
                    (issued.grant.grant_id,),
                )
                self.assertEqual(
                    tuple(row[0] for row in cursor.fetchall()),
                    confirmed.machine_ids,
                )

                # Target audit survives later host-catalog deletion.
                cursor.execute(
                    f"DELETE FROM {hosts} WHERE machine_id=%s",
                    ("bg-c",),
                )
            connection.commit()
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT host_id,machine_id FROM {targets} "
                    "WHERE grant_id=%s AND machine_id=%s",
                    (issued.grant.grant_id, "bg-c"),
                )
                self.assertEqual(cursor.fetchone(), (None, "bg-c"))

        revoked_at = issued_at + timedelta(minutes=5)
        with patch.object(admin, "_now", return_value=revoked_at):
            admin.revoke_grant(
                actor,
                grant_id=issued.grant.grant_id,
            )
            # Idempotent retry preserves the first revoke actor/time.
            admin.revoke_grant(
                actor,
                grant_id=issued.grant.grant_id,
            )
        revoked_audit = next(
            item for item in admin.list_grants(actor)
            if item.grant_id == issued.grant.grant_id
        )
        self.assertEqual(revoked_audit.revoked_by, "ci-issuer")
        self.assertIsNotNone(revoked_audit.revoked_at)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT revoked_at,revoked_by FROM {grants} "
                    "WHERE grant_id=%s",
                    (issued.grant.grant_id,),
                )
                row = cursor.fetchone()
                self.assertIsNotNone(row[0])
                self.assertEqual(row[1], "ci-issuer")

    def test_schema_disk_names_and_physical_move_between_hosts(self) -> None:
        first_time = datetime.now(timezone.utc).replace(microsecond=100000)
        second_time = first_time + timedelta(seconds=1)

        self.database.sync_core(self._host("machine-a", "host-a"))
        first = self.database.sync_provider(
            "machine-a",
            HubProviderSnapshot(
                "disks",
                "disks",
                (self._disk("backup_disk", first_time),),
            ),
        )
        self.assertEqual(first.item_count, 1)
        self.assertEqual(first.remote_updates, ())

        self.database.sync_core(self._host("machine-b", "host-b"))
        moved = self.database.sync_provider(
            "machine-b",
            HubProviderSnapshot(
                "disks",
                "disks",
                (self._disk("", None),),
            ),
        )
        self.assertEqual(len(moved.remote_updates), 1)
        self.assertEqual(moved.remote_updates[0].display_name, "backup_disk")

        updated = self.database.sync_provider(
            "machine-b",
            HubProviderSnapshot(
                "disks",
                "disks",
                (self._disk("archive_disk", second_time),),
            ),
        )
        self.assertEqual(updated.remote_updates, ())

        stale = self.database.sync_provider(
            "machine-a",
            HubProviderSnapshot(
                "disks",
                "disks",
                (self._disk("backup_disk", first_time),),
            ),
        )
        self.assertEqual(len(stale.remote_updates), 1)
        self.assertEqual(stale.remote_updates[0].display_name, "archive_disk")

        disks = table_identifier(self.settings, "disks")
        host_disks = table_identifier(self.settings, "host_disks")
        hosts = table_identifier(self.settings, "hosts")
        migrations = table_identifier(self.settings, "schema_migrations")
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT display_name FROM {disks} WHERE ptuuid=%s",
                    ("abcd-1234",),
                )
                self.assertEqual(cursor.fetchone()[0], "archive_disk")
                cursor.execute(f"SELECT COUNT(*) FROM {host_disks}")
                self.assertEqual(cursor.fetchone()[0], 1)
                cursor.execute(
                    f"SELECT h.machine_id FROM {host_disks} hd "
                    f"JOIN {hosts} h ON h.id=hd.host_id"
                )
                self.assertEqual(cursor.fetchone()[0], "machine-a")
                cursor.execute(
                    f"SELECT fqdn, service_host FROM {hosts} WHERE machine_id=%s",
                    ("machine-a",),
                )
                self.assertEqual(
                    cursor.fetchone(),
                    ("host-a.example.test", "service.host-a.example.test"),
                )
                cursor.execute(f"SELECT MAX(version) FROM {migrations}")
                self.assertEqual(cursor.fetchone()[0], 18)

    def test_upgrade_003_to_004_preserves_existing_hosts(self) -> None:
        old_settings = replace(
            self.settings, database=f"{self.settings.database}_upgrade"
        )
        db = HubDatabase(old_settings)
        with db.connect(include_database=False) as connection:
            with connection.cursor() as cursor:
                cursor.execute(f"CREATE DATABASE `{old_settings.database}`")
            connection.commit()
        try:
            with db.connect() as connection:
                old_schema = self._historical_schema(old_settings, 3)
                self.assertEqual(old_schema.apply(connection), 3)
                hosts = table_identifier(old_settings, "hosts")
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"INSERT INTO {hosts} "
                        "(machine_id, hostname, fqdn, first_seen_at, last_seen_at) "
                        "VALUES (%s, %s, %s, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6))",
                        ("old-machine", "old-host", "old-host.example.test"),
                    )
                connection.commit()
                new_schema = self._historical_schema(old_settings, 4)
                self.assertEqual(new_schema.apply(connection), 4)
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT hostname, fqdn, name, description, auto_sync_enabled "
                        f"FROM {hosts} WHERE machine_id=%s",
                        ("old-machine",),
                    )
                    self.assertEqual(
                        cursor.fetchone(),
                        ("old-host", "old-host.example.test", None, None, None),
                    )
        finally:
            with db.connect(include_database=False) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"DROP DATABASE IF EXISTS `{old_settings.database}`"
                    )
                connection.commit()


    def test_ssh_security_account_inventory_roundtrip(self) -> None:
        self.database.sync_core(self._host("ssh-security-host", "ssh-security-host"))
        root = HubSshSecurityAccount(
            username="root",
            role="UID0",
            authorized_keys=1,
            password_state="LOCK",
            totp_state="OFF",
            pubkey_auth="yes",
            password_auth="yes",
            kbd_interactive_auth="no",
            authentication_methods="any",
            permit_root_login="without-password",
            sudo_nopasswd=False,
            risk="WARN",
            risk_reason="root AuthenticationMethods is not constrained",
        )
        admin = HubSshSecurityAccount(
            username="dvestezar",
            role="SUDO",
            authorized_keys=1,
            password_state="LOCK",
            totp_state="READY",
            pubkey_auth="yes",
            password_auth="no",
            kbd_interactive_auth="yes",
            authentication_methods="publickey,keyboard-interactive:pam",
            permit_root_login="",
            sudo_nopasswd=False,
            risk="OK",
            risk_reason="",
        )
        snapshot = HubProviderSnapshot(
            "ssh_security_accounts",
            "ssh_security_accounts",
            (root, admin),
            min_schema_version=11,
        )
        result = self.database.sync_provider("ssh-security-host", snapshot)
        self.assertEqual(result.item_count, 2)

        warnings = self.database.list_ssh_security_accounts("WARN")
        matching = [
            row for row in warnings
            if row.machine_id == "ssh-security-host"
        ]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0].account.username, "root")
        self.assertEqual(matching[0].account.password_state, "LOCK")

        # A complete successful snapshot owns this host scope and removes stale rows.
        result = self.database.sync_provider(
            "ssh-security-host",
            HubProviderSnapshot(
                "ssh_security_accounts",
                "ssh_security_accounts",
                (admin,),
                min_schema_version=11,
            ),
        )
        self.assertEqual(result.item_count, 1)
        rows = [
            row for row in self.database.list_ssh_security_accounts()
            if row.machine_id == "ssh-security-host"
        ]
        self.assertEqual([row.account.username for row in rows], ["dvestezar"])

    def test_policy_decision_schema_012_roundtrip(self) -> None:
        host = self._host("decision-host", "decision-host")
        self.database.sync_core(host)
        hosts = table_identifier(self.settings, "hosts")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT id FROM {hosts} WHERE machine_id=%s",
                    (host.machine_id,),
                )
                host_id = int(cursor.fetchone()[0])
                self.assertTrue(sync_policy_decision(
                    cursor,
                    self.settings,
                    host_id=host_id,
                    policy_key="firewall",
                    status="rejected",
                    policy_hash="a" * 64,
                    policy_revision=9,
                    reason="maintenance access",
                    decided_at=now,
                    now=now,
                ))
            connection.commit()

        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                decisions = list_policy_decisions(
                    cursor,
                    self.settings,
                    policy_key="firewall",
                )
        self.assertIn(host.machine_id, decisions)
        self.assertEqual(decisions[host.machine_id][0], "rejected")
        self.assertEqual(decisions[host.machine_id][2], 9)

    def test_shared_network_lists_schema_013_roundtrip_and_revision_guard(self) -> None:
        first = self.database.replace_shared_network_lists(
            expected_revision=0,
            lists=(
                HubNetworkList("home", ("203.0.113.8/32",)),
                HubNetworkList("vpn", ("10.8.88.0/23", "2001:db8::/64")),
            ),
            updated_by="test:integration",
        )
        self.assertEqual(first.revision, 1)
        self.assertEqual([item.name for item in first.lists], ["home", "vpn"])

        loaded = self.database.get_shared_network_lists()
        self.assertEqual(loaded.revision, 1)
        self.assertEqual(loaded.policy_hash, first.policy_hash)
        self.assertEqual(loaded.lists, first.lists)

        with self.assertRaises(HubNetworkListsConflict):
            self.database.replace_shared_network_lists(
                expected_revision=0,
                lists=(HubNetworkList("work", ("192.0.2.0/24",)),),
                updated_by="test:stale",
            )

        second = self.database.replace_shared_network_lists(
            expected_revision=1,
            lists=(HubNetworkList("work", ("192.0.2.0/24",)),),
            updated_by="test:integration",
        )
        self.assertEqual(second.revision, 2)
        self.assertNotEqual(second.policy_hash, first.policy_hash)

        # A local edit that was left dirty while Hub was offline is recovered
        # by the normal provider sync only when its base revision still matches.
        host = self._host("network-lists-host", "network-lists-host")
        self.database.sync_core(host)
        dirty_lists = (
            HubNetworkList("home", ("203.0.113.44/32",)),
            HubNetworkList("work", ("192.0.2.0/24",)),
        )
        from libs.app.hub.network_lists_store import network_lists_hash
        dirty_hash = network_lists_hash(dirty_lists)
        recovered = self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "network_lists",
                "network_lists",
                (
                    HubNetworkListsStatus(
                        local_hash=dirty_hash,
                        hub_revision=2,
                        hub_hash=second.policy_hash,
                        dirty=True,
                        lists=dirty_lists,
                    ),
                ),
                min_schema_version=13,
            ),
        )
        self.assertEqual(len(recovered.remote_updates), 1)
        self.assertEqual(recovered.remote_updates[0].revision, 3)
        self.assertEqual(
            self.database.get_shared_network_lists().policy_hash,
            dirty_hash,
        )

    def test_optional_005_group_migration_and_user_owned_membership(self) -> None:
        # A separate fixture database protects unrelated Hub installation data.
        old_settings = replace(
            self.settings, database=f"{self.settings.database}_groups"
        )
        db = HubDatabase(old_settings)
        with db.connect(include_database=False) as connection:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP DATABASE IF EXISTS `{old_settings.database}`")
                cursor.execute(f"CREATE DATABASE `{old_settings.database}`")
            connection.commit()
        try:
            with db.connect() as connection:
                old_schema = self._historical_schema(old_settings, 4)
                self.assertEqual(old_schema.apply(connection), 4)

            # The 2.5.0 writer must remain usable while shared DB stays at 004.
            before = db.check_status()
            self.assertEqual(before.state, HubState.READY)
            self.assertEqual(before.schema_version, 4)
            self.assertEqual(before.latest_schema_version, 18)
            self.assertEqual(before.message, "ready")
            db.sync_core(self._host("new-host", "new-host"))

            with db.connect() as connection:
                manager = self._historical_schema(old_settings, 5)
                self.assertEqual(manager.apply(connection), 5)
                self.assertTrue(HubSchemaManager(old_settings).check(connection).current)

            hosts = table_identifier(old_settings, "hosts")
            groups = table_identifier(old_settings, "host_groups")
            with db.connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT group_id FROM {hosts} WHERE machine_id=%s",
                        ("new-host",),
                    )
                    self.assertEqual(cursor.fetchone(), (None,))
                    cursor.execute(
                        f"INSERT INTO {groups} (code, name, description) "
                        "VALUES (%s,%s,%s)",
                        ("production", "Production", "# Server fleet"),
                    )
                    group_id = cursor.lastrowid
                    cursor.execute(
                        f"UPDATE {hosts} SET group_id=%s WHERE machine_id=%s",
                        (group_id, "new-host"),
                    )
                connection.commit()

            # Upgrade real legacy membership, then verify the typed N:M writer.
            self.assertEqual(db.initialize_or_upgrade_schema(), 18)
            group_admin = HubHostGroupAdmin(db)
            group_actor = HubHostGroupActor("fixture", (HOST_GROUP_WRITE_PERMISSION,))
            initial = group_admin.get_memberships(group_actor, "new-host")
            self.assertEqual(initial.group_codes, ("production",))
            group_admin.create_group(group_actor, code="proxy", name="Proxy")
            changed = group_admin.replace_memberships(
                group_actor, machine_id="new-host",
                group_codes=("production", "proxy"),
                expected_snapshot_sha256=initial.snapshot_sha256,
            )
            self.assertEqual(changed.group_codes, ("production", "proxy"))
            with self.assertRaises(HubHostGroupConflict):
                group_admin.replace_memberships(
                    group_actor, machine_id="new-host", group_codes=("production",),
                    expected_snapshot_sha256=initial.snapshot_sha256,
                )

            # Neither core sync nor a later hostname change may reset group_id.
            db.sync_core(self._host("new-host", "renamed-host"))
            self.assertEqual(group_admin.get_memberships(group_actor, "new-host"), changed)
            db.sync_core(self._host("fresh-host", "fresh-host"))
            with db.connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT machine_id, group_id FROM {hosts} "
                        "ORDER BY machine_id"
                    )
                    self.assertEqual(
                        cursor.fetchall(),
                        (("fresh-host", None), ("new-host", group_id)),
                    )
                    # Renaming or removing a group is a central user operation.
                    cursor.execute(f"DELETE FROM {groups} WHERE id=%s", (group_id,))
                connection.commit()
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT group_id FROM {hosts} WHERE machine_id=%s",
                        ("new-host",),
                    )
                    self.assertEqual(cursor.fetchone(), (None,))
            self.assertEqual(
                group_admin.get_memberships(group_actor, "new-host").group_codes,
                ("proxy",),
            )
        finally:
            with db.connect(include_database=False) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"DROP DATABASE IF EXISTS `{old_settings.database}`"
                    )
                connection.commit()

    def test_schema_004_mandatory_and_005_checksum_guard(self) -> None:
        # Do not tolerate missing mandatory 004 or an altered known migration.
        old_settings = replace(
            self.settings, database=f"{self.settings.database}_integrity"
        )
        db = HubDatabase(old_settings)
        with db.connect(include_database=False) as connection:
            with connection.cursor() as cursor:
                cursor.execute(f"DROP DATABASE IF EXISTS `{old_settings.database}`")
                cursor.execute(f"CREATE DATABASE `{old_settings.database}`")
            connection.commit()
        try:
            with db.connect() as connection:
                old_schema = self._historical_schema(old_settings, 3)
                self.assertEqual(old_schema.apply(connection), 3)
                check = HubSchemaManager(old_settings).check(connection)
                self.assertFalse(check.current)
                self.assertEqual(check.current_version, 3)
                self.assertEqual(check.latest_version, 18)
            db.initialize_or_upgrade_schema()
            migrations = table_identifier(old_settings, "schema_migrations")
            with db.connect() as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"UPDATE {migrations} SET checksum_sha256=%s "
                        "WHERE version=6",
                        ("0" * 64,),
                    )
                connection.commit()
                check = HubSchemaManager(old_settings).check(connection)
                self.assertFalse(check.current)
                self.assertIn("Checksum mismatch", check.error)
        finally:
            with db.connect(include_database=False) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"DROP DATABASE IF EXISTS `{old_settings.database}`"
                    )
                connection.commit()

    def test_host_ui_metadata_is_never_overwritten_by_sync(self) -> None:
        hosts = table_identifier(self.settings, "hosts")
        first = replace(
            self._host("machine-metadata", "host-first"),
            auto_sync_enabled=True,
        )
        self.database.sync_core(first)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT name, description, auto_sync_enabled, "
                    f"COALESCE(NULLIF(name, ''), NULLIF(fqdn, ''), hostname) "
                    f"FROM {hosts} WHERE machine_id=%s",
                    ("machine-metadata",),
                )
                self.assertEqual(
                    cursor.fetchone(),
                    (None, None, 1, "host-first.example.test"),
                )
                cursor.execute(
                    f"UPDATE {hosts} SET name=%s, description=%s WHERE machine_id=%s",
                    ("Výrobní server", "# Provoz\n\nRuční popis v **Markdownu**.", "machine-metadata"),
                )
            connection.commit()

        renamed = replace(
            first,
            hostname="host-second",
            fqdn="host-second.example.test",
            auto_sync_enabled=False,
        )
        self.database.sync_core(renamed)
        self.database.sync_core(replace(renamed, auto_sync_enabled=None))
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT name, description, auto_sync_enabled, fqdn FROM {hosts} "
                    "WHERE machine_id=%s",
                    ("machine-metadata",),
                )
                self.assertEqual(
                    cursor.fetchone(),
                    (
                        "Výrobní server",
                        "# Provoz\n\nRuční popis v **Markdownu**.",
                        0,
                        "host-second.example.test",
                    ),
                )

    def test_host_local_firewall_sync_never_overwrites_central_rules(self) -> None:
        host = self._host("machine-firewall", "host-firewall")
        self.database.sync_core(host)
        rules = table_identifier(self.settings, "firewall_rules")
        servers = table_identifier(self.settings, "firewall_vpn_servers")
        hosts = table_identifier(self.settings, "hosts")

        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT id FROM {hosts} WHERE machine_id=%s",
                    (host.machine_id,),
                )
                host_id = cursor.fetchone()[0]
                cursor.execute(
                    f"INSERT INTO {servers} "
                    "(server_uid, origin, target_kind, host_id, group_id, name, "
                    "server_ip, server_mask, interface_name, last_seen_at) "
                    "VALUES (%s,%s,%s,%s,NULL,%s,%s,%s,%s,UTC_TIMESTAMP(6))",
                    (
                        "e" * 32, "central", "host", host_id,
                        "Central VPN", "10.99.0.1", 24, "tun99",
                    ),
                )
                cursor.execute(
                    f"INSERT INTO {rules} "
                    "(rule_uid, origin, target_kind, host_id, group_id, rule_type, "
                    "enabled, name, direction, action, protocol, source, destination, "
                    "destination_invert, port_from, port_to, interface_name, ban_to, "
                    "last_seen_at) "
                    "VALUES (%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,UTC_TIMESTAMP(6))",
                    (
                        "d" * 32, "central", "host", host_id, "standard", 1,
                        "Central SSH", "input", "allow", "tcp",
                        "198.51.100.10/32", "", 0, 22, 22, "", None,
                    ),
                )
            connection.commit()

        local_server_uid = "c" * 32
        server_result = self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_vpn_servers",
                "firewall_vpn_servers",
                (
                    HubFirewallVpnServer(
                        local_server_uid,
                        "Local VPN",
                        "10.8.88.1",
                        23,
                        "tun+",
                    ),
                ),
                min_schema_version=8,
            ),
        )
        self.assertEqual(server_result.item_count, 1)

        result = self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_rules",
                "firewall_rules",
                (
                    HubFirewallRule(
                        "a" * 32,
                        "vpn_ban",
                        True,
                        "Alice",
                        direction="input",
                        action="deny",
                        protocol="any",
                        source="10.8.89.12/32",
                        ban_to="2026-12-31",
                        vpn_server_uid=local_server_uid,
                    ),
                    HubFirewallRule(
                        "b" * 32,
                        "standard",
                        True,
                        "Office HTTPS",
                        direction="input",
                        action="allow",
                        protocol="tcp",
                        source="203.0.113.0/24",
                        src_ports="40000-40100",
                        dst_ports="80,443,8080-8090",
                    ),
                ),
                min_schema_version=8,
            ),
        )
        self.assertEqual(result.item_count, 2)

        self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_rules",
                "firewall_rules",
                (
                    HubFirewallRule(
                        "b" * 32,
                        "standard",
                        False,
                        "Office HTTPS",
                        direction="input",
                        action="allow",
                        protocol="tcp",
                        source="203.0.113.0/24",
                        src_ports="40000-40100",
                        dst_ports="80,443,8080-8090",
                    ),
                ),
                min_schema_version=8,
            ),
        )

        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT rule_uid, origin, target_kind, enabled, name, "
                    "vpn_server_uid, src_ports, dst_ports "
                    f"FROM {rules} WHERE host_id=%s ORDER BY origin, rule_uid",
                    (host_id,),
                )
                self.assertEqual(
                    cursor.fetchall(),
                    (
                        (
                            "d" * 32, "central", "host", 1, "Central SSH",
                            None, "", "",
                        ),
                        (
                            "b" * 32, "host_local", "host", 0, "Office HTTPS",
                            None, "40000-40100", "80,443,8080-8090",
                        ),
                    ),
                )
                cursor.execute(
                    f"SELECT server_uid, origin, target_kind, name, interface_name "
                    f"FROM {servers} WHERE host_id=%s ORDER BY origin, server_uid",
                    (host_id,),
                )
                self.assertEqual(
                    cursor.fetchall(),
                    (
                        ("e" * 32, "central", "host", "Central VPN", "tun99"),
                        (
                            local_server_uid,
                            "host_local",
                            "host",
                            "Local VPN",
                            "tun+",
                        ),
                    ),
                )

        with self.assertRaises(ValueError):
            self.database.sync_provider(
                host.machine_id,
                HubProviderSnapshot(
                    "firewall_rules",
                    "firewall_rules",
                    (
                        HubFirewallRule(
                            "z" * 32,
                            "standard",
                            True,
                            source="203.0.113.4/32",
                        ),
                    ),
                    min_schema_version=8,
                ),
            )

    def test_central_firewall_policy_selects_all_group_host_in_position_order(self) -> None:
        host = self._host("machine-central-policy", "host-central-policy")
        self.database.sync_core(host)
        rules = table_identifier(self.settings, "firewall_rules")
        servers = table_identifier(self.settings, "firewall_vpn_servers")
        hosts = table_identifier(self.settings, "hosts")
        groups = table_identifier(self.settings, "host_groups")

        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"INSERT INTO {groups} (code,name,description) VALUES (%s,%s,%s)",
                    ("prod", "Production", ""),
                )
                group_id = cursor.lastrowid
                cursor.execute(
                    f"UPDATE {hosts} SET group_id=%s WHERE machine_id=%s",
                    (group_id, host.machine_id),
                )
                cursor.execute(
                    f"SELECT id FROM {hosts} WHERE machine_id=%s",
                    (host.machine_id,),
                )
                host_id = cursor.fetchone()[0]
                memberships = table_identifier(self.settings, "host_group_memberships")
                cursor.execute(
                    f"INSERT INTO {groups} (code,name,description) VALUES (%s,%s,%s)",
                    ("secondary-policy", "Secondary policy", ""),
                )
                second_group_id = cursor.lastrowid
                cursor.executemany(
                    f"INSERT INTO {memberships} (host_id,group_id) VALUES (%s,%s)",
                    [(host_id, group_id), (host_id, second_group_id)],
                )

                cursor.executemany(
                    f"INSERT INTO {rules} "
                    "(rule_uid,origin,target_kind,position,host_id,group_id,"
                    "rule_type,enabled,name,direction,action,protocol,source,"
                    "destination,destination_invert,src_ports,dst_ports,"
                    "interface_name,ban_to,last_seen_at) "
                    "VALUES (%s,'central',%s,%s,%s,%s,'standard',1,%s,"
                    "'input','allow','tcp','','',0,'',%s,'',NULL,UTC_TIMESTAMP(6))",
                    (
                        ("1" * 32, "all", 20, None, None, "all-20", "80"),
                        ("2" * 32, "all", 10, None, None, "all-10", "443"),
                        ("3" * 32, "group", 5, None, group_id, "group-5", "8080"),
                        ("5" * 32, "group", 6, None, second_group_id, "group-6", "8081"),
                        ("4" * 32, "host", 1, host_id, None, "host-1", "22"),
                    ),
                )
                cursor.execute(
                    f"INSERT INTO {servers} "
                    "(server_uid,origin,target_kind,host_id,group_id,name,"
                    "server_ip,server_mask,interface_name,last_seen_at) "
                    "VALUES (%s,'central','group',NULL,%s,%s,%s,%s,%s,UTC_TIMESTAMP(6))",
                    ("a" * 32, group_id, "Central VPN", "10.9.0.1", 24, "tun9"),
                )
            connection.commit()

        result = self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_central_policy",
                "firewall_central_policy",
                (HubFirewallPolicyStatus(),),
                min_schema_version=10,
            ),
        )
        self.assertEqual(result.item_count, 6)
        self.assertEqual(len(result.remote_updates), 1)
        update = result.remote_updates[0]
        self.assertIsInstance(update, HubFirewallPolicyUpdate)
        self.assertEqual(update.group_id, group_id)
        self.assertEqual(update.group_ids, tuple(sorted((group_id, second_group_id))))
        self.assertEqual(
            [(item.target_kind, item.position, item.name) for item in update.rules],
            [
                ("all", 10, "all-10"),
                ("all", 20, "all-20"),
                ("group", 5, "group-5"),
                ("group", 6, "group-6"),
                ("host", 1, "host-1"),
            ],
        )
        self.assertEqual(
            [(item.target_kind, item.name) for item in update.vpn_servers],
            [("group", "Central VPN")],
        )

    def test_central_firewall_admin_tracks_desired_delivered_applied_state(self) -> None:
        host = self._host("machine-policy-admin", "host-policy-admin")
        self.database.sync_core(host)
        admin = HubFirewallPolicyAdmin(self.database)
        actor = HubFirewallPolicyActor(
            "web-user",
            frozenset({"firewall.policy.write"}),
        )
        target = HubFirewallPolicyTarget(
            "host",
            machine_id=host.machine_id,
        )
        rule = HubCentralFirewallRule(
            rule_uid="7" * 32,
            target_kind="host",
            position=10,
            rule_type="standard",
            enabled=False,
            name="Disabled integration test",
            direction="input",
            action="allow",
            protocol="tcp",
            dst_ports="65534",
        )

        self.assertFalse(hasattr(admin, "apply"))
        self.assertEqual(admin.current_revision(actor=actor), 0)

        with self.assertRaises(PermissionError):
            admin.upsert_rule(
                actor=HubFirewallPolicyActor("reader", frozenset()),
                target=target,
                rule=rule,
                expected_revision=0,
            )

        created = admin.upsert_rule(
            actor=actor,
            target=target,
            rule=rule,
            expected_revision=0,
        )
        self.assertEqual(created.revision, 1)
        self.assertEqual(len(created.affected_hosts), 1)
        state = created.affected_hosts[0]
        self.assertEqual(state.machine_id, host.machine_id)
        self.assertEqual(state.state, "waiting_for_delivery")
        self.assertEqual(state.desired_revision, 1)
        self.assertTrue(state.desired_hash)
        self.assertEqual(state.delivered_hash, "")
        self.assertEqual(state.applied_hash, "")

        snapshot = admin.get_snapshot(actor=actor)
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(snapshot.updated_by, "web-user")
        self.assertEqual(len(snapshot.rules), 1)
        self.assertEqual(snapshot.rules[0].target.machine_id, host.machine_id)
        self.assertEqual(snapshot.rules[0].rule.rule_uid, rule.rule_uid)
        self.assertFalse(snapshot.rules[0].rule.enabled)
        self.assertEqual(
            next(
                item.state for item in snapshot.host_states
                if item.machine_id == host.machine_id
            ),
            "waiting_for_delivery",
        )
        with self.assertRaises(PermissionError):
            admin.get_snapshot(
                actor=HubFirewallPolicyActor("no-read", frozenset())
            )

        with self.assertRaises(HubFirewallPolicyRevisionConflict):
            admin.upsert_rule(
                actor=actor,
                target=target,
                rule=replace(rule, name="stale update"),
                expected_revision=0,
            )

        result = self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_central_policy",
                "firewall_central_policy",
                (HubFirewallPolicyStatus(),),
                min_schema_version=10,
            ),
        )
        self.assertEqual(result.item_count, 1)
        update = result.remote_updates[0]
        self.assertEqual(update.policy_revision, 1)
        self.assertEqual(update.policy_hash, state.desired_hash)
        self.assertFalse(update.rules[0].enabled)

        self.database.ack_remote_updates(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_central_policy",
                "firewall_central_policy",
                (HubFirewallPolicyStatus(),),
                min_schema_version=10,
            ),
            result.remote_updates,
        )
        delivered = admin.list_host_states(actor=actor)
        delivered_state = next(
            item for item in delivered if item.machine_id == host.machine_id
        )
        self.assertEqual(delivered_state.state, "waiting_for_apply")
        self.assertEqual(delivered_state.delivered_hash, update.policy_hash)
        self.assertEqual(delivered_state.applied_hash, "")

        self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "firewall_central_policy",
                "firewall_central_policy",
                (
                    HubFirewallPolicyStatus(
                        cached_hash=update.policy_hash,
                        cached_revision=1,
                        applied_hash=update.policy_hash,
                        applied_revision=1,
                        apply_status="applied",
                        applied_at=datetime.now(timezone.utc),
                    ),
                ),
                min_schema_version=10,
            ),
        )
        applied_state = next(
            item for item in admin.list_host_states(actor=actor)
            if item.machine_id == host.machine_id
        )
        self.assertEqual(applied_state.state, "applied")
        self.assertEqual(applied_state.applied_hash, update.policy_hash)
        self.assertEqual(applied_state.apply_status, "applied")

        deleted = admin.delete_rule(
            rule.rule_uid,
            actor=actor,
            expected_revision=1,
        )
        self.assertEqual(deleted.revision, 2)
        deleted_state = deleted.affected_hosts[0]
        self.assertEqual(deleted_state.state, "waiting_for_delivery")
        self.assertNotEqual(deleted_state.desired_hash, update.policy_hash)
        self.assertEqual(deleted_state.apply_status, "unknown")
        self.assertEqual(deleted_state.apply_error, "")

    def test_single_service_provider_survives_core_and_cleans_own_key_only(self) -> None:
        host = replace(
            self._host("machine-service-inventory", "host-services"),
            services=(HubService("ssh", True, port=2222, status="active"),),
        )
        self.database.sync_core(host)
        first = self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "bacula_fd", "service",
                (HubService("bacula_fd", True, status="active", version="13.0"),),
            ),
        )
        self.assertEqual(first.item_count, 1)
        # A second core inventory must not delete third-party service records.
        self.database.sync_core(host)
        table = table_identifier(self.settings, "host_services")
        hosts = table_identifier(self.settings, "hosts")
        sources = table_identifier(self.settings, "sync_sources")
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT s.service_key, s.port, s.detected, s.status "
                    f"FROM {table} s JOIN {hosts} h ON s.host_id=h.id "
                    "WHERE h.machine_id=%s ORDER BY s.service_key",
                    (host.machine_id,),
                )
                self.assertEqual(
                    cursor.fetchall(),
                    (("bacula_fd", None, 1, "active"), ("ssh", 2222, 1, "active")),
                )
        # Reject provider attempts to take over a core-owned service.
        with self.assertRaises(ValueError):
            self.database.sync_provider(
                host.machine_id,
                HubProviderSnapshot("ssh", "service", (HubService("ssh", True),)),
            )
        with self.assertRaises(ValueError):
            self.database.sync_provider(
                host.machine_id,
                HubProviderSnapshot(
                    "bacula_fd", "service",
                    (HubService("other", True),),
                ),
            )
        # An absent service remains visible as detected=False.
        self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot(
                "bacula_fd", "service",
                (HubService("bacula_fd", False, status="absent"),),
            ),
        )
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT s.detected, s.status FROM {table} s "
                    f"JOIN {hosts} h ON s.host_id=h.id "
                    "WHERE h.machine_id=%s AND s.service_key=%s",
                    (host.machine_id, "bacula_fd"),
                )
                self.assertEqual(cursor.fetchone(), (0, "absent"))
        # A complete successful empty collector snapshot deletes only its row.
        self.database.sync_provider(
            host.machine_id,
            HubProviderSnapshot("bacula_fd", "service", ()),
        )
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT s.service_key FROM {table} s "
                    f"JOIN {hosts} h ON s.host_id=h.id "
                    "WHERE h.machine_id=%s",
                    (host.machine_id,),
                )
                self.assertEqual(cursor.fetchall(), (("ssh",),))
                cursor.execute(
                    f"SELECT source_key, status, item_count FROM {sources} s "
                    f"JOIN {hosts} h ON s.host_id=h.id "
                    "WHERE h.machine_id=%s AND source_key=%s",
                    (host.machine_id, "bacula_fd"),
                )
                self.assertEqual(cursor.fetchone(), ("bacula_fd", "ok", 0))

    def test_disconnected_catalog_names_sync_without_fake_attachment(self) -> None:
        first_time = datetime.now(timezone.utc).replace(microsecond=200000)
        second_time = first_time + timedelta(seconds=1)
        self.database.sync_core(self._host("machine-d", "host-d"))

        self.database.sync_provider(
            "machine-d",
            HubProviderSnapshot(
                "disks",
                "disks",
                (
                    HubDisk(
                        ptuuid="known-offline",
                        device_name="sdc",
                        device_path="/dev/sdc",
                        display_name="old_name",
                        name_updated_at=first_time,
                        size_bytes=5_000_000,
                        device_type="disk",
                        partition_count=2,
                        mountpoint_count=0,
                        is_system_disk=False,
                    ),
                ),
            ),
        )

        disks = table_identifier(self.settings, "disks")
        host_disks = table_identifier(self.settings, "host_disks")
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT size_bytes, last_seen_at FROM {disks} WHERE ptuuid=%s",
                    ("known-offline",),
                )
                original_size, original_last_seen = cursor.fetchone()

        result = self.database.sync_provider(
            "machine-d",
            HubProviderSnapshot(
                "disks",
                "disks",
                (
                    self._catalog_disk(
                        "known-offline", "renamed_offline", second_time
                    ),
                    self._catalog_disk(
                        "catalog-only", "image_template", second_time
                    ),
                ),
            ),
        )
        self.assertEqual(result.item_count, 2)

        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT display_name, size_bytes, last_seen_at FROM {disks} "
                    "WHERE ptuuid=%s",
                    ("known-offline",),
                )
                name, size_bytes, last_seen_at = cursor.fetchone()
                self.assertEqual(name, "renamed_offline")
                self.assertEqual(size_bytes, original_size)
                self.assertEqual(last_seen_at, original_last_seen)
                cursor.execute(
                    f"SELECT display_name, size_bytes FROM {disks} WHERE ptuuid=%s",
                    ("catalog-only",),
                )
                self.assertEqual(cursor.fetchone(), ("image_template", 0))
                cursor.execute(
                    f"SELECT COUNT(*) FROM {host_disks} hd "
                    f"JOIN {disks} d ON d.id=hd.disk_id "
                    "WHERE d.ptuuid IN (%s, %s)",
                    ("known-offline", "catalog-only"),
                )
                self.assertEqual(cursor.fetchone()[0], 0)

    def test_duplicate_ptuuid_on_one_host_is_rejected_transactionally(self) -> None:
        self.database.sync_core(self._host("machine-c", "host-c"))
        duplicate = HubDisk(
            **{
                **self._disk("one", datetime.now(timezone.utc)).__dict__,
                "device_name": "sdc",
                "device_path": "/dev/sdc",
            }
        )
        with self.assertRaisesRegex(ValueError, "Duplicate PTUUID"):
            self.database.sync_provider(
                "machine-c",
                HubProviderSnapshot(
                    "disks",
                    "disks",
                    (
                        self._disk("one", datetime.now(timezone.utc)),
                        duplicate,
                    ),
                ),
            )


if __name__ == "__main__":
    unittest.main()
