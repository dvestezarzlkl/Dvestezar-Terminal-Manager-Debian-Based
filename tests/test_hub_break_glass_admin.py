from __future__ import annotations

import unittest

from libs.app.break_glass import BreakGlassScope
from libs.app.hub.host_group_admin import (
    HOST_GROUP_READ_PERMISSION, HOST_GROUP_WRITE_PERMISSION,
    HubHostGroupActor, HubHostGroupAdmin, HubHostGroupError, membership_snapshot,
)
from libs.app.hub.host_groups import host_group_ids
from libs.app.hub.break_glass_admin import (
    BREAK_GLASS_READ_PERMISSION,
    BREAK_GLASS_WRITE_PERMISSION,
    HubBreakGlassActor,
    HubBreakGlassAdmin,
    HubBreakGlassAdminError,
    scope_snapshot_sha256,
)


class _Cursor:
    def __init__(self, *, group_id=7, hosts=(), multigroup=False, memberships=()):
        self.multigroup = multigroup
        self.memberships = tuple(memberships)
        self.group_id = group_id
        self.hosts = tuple(hosts)
        self.sql = ""
        self.params = ()

    def execute(self, sql, params=()):
        self.sql = sql
        self.params = params

    def fetchone(self):
        if "schema_migrations" in self.sql:
            return (16,) if self.multigroup else None
        if "host_groups" in self.sql:
            return (self.group_id,) if self.group_id else None
        return None

    def fetchall(self):
        if "SELECT group_id FROM" in self.sql:
            return list(self.memberships)
        if "hub_hosts" in self.sql:
            return list(self.hosts)
        return []


class _Settings:
    prefix = "hub_"
    database = "sysapps"

    def validate(self):
        return True, ""


class BreakGlassHubAdminPureTests(unittest.TestCase):
    def _admin(self):
        admin = object.__new__(HubBreakGlassAdmin)
        admin.settings = _Settings()
        return admin

    def test_snapshot_hash_is_order_independent_but_membership_sensitive(self):
        first = scope_snapshot_sha256(("b", "a"))
        second = scope_snapshot_sha256(("a", "b"))
        third = scope_snapshot_sha256(("a", "b", "c"))
        self.assertEqual(first, second)
        self.assertNotEqual(first, third)

    def test_actor_permissions_fail_closed(self):
        read = HubBreakGlassActor(
            "viewer",
            (BREAK_GLASS_READ_PERMISSION,),
        )
        self.assertEqual(
            HubBreakGlassAdmin._actor_subject(
                read,
                permission=BREAK_GLASS_READ_PERMISSION,
            ),
            "viewer",
        )
        with self.assertRaises(PermissionError):
            HubBreakGlassAdmin._actor_subject(
                read,
                permission=BREAK_GLASS_WRITE_PERMISSION,
            )

    def test_group_scope_resolves_current_hosts(self):
        admin = self._admin()
        cursor = _Cursor(
            hosts=((1, "machine-a"), (2, "machine-b")),
        )
        rows = admin._resolve_scope_rows(
            cursor,
            BreakGlassScope("group", group_code="prod"),
            lock=True,
        )
        self.assertEqual(
            rows,
            ((1, "machine-a"), (2, "machine-b")),
        )
        self.assertIn("FOR UPDATE", cursor.sql)
        self.assertEqual(cursor.params, (7,))

    def test_group_scope_uses_canonical_membership_table(self):
        cursor = _Cursor(multigroup=True, hosts=((1, "machine-a"), (2, "machine-b")))
        rows = self._admin()._resolve_scope_rows(
            cursor, BreakGlassScope("group", group_code="prod"), lock=True,
        )
        self.assertEqual(rows, ((1, "machine-a"), (2, "machine-b")))
        self.assertIn("host_group_memberships", cursor.sql)
        self.assertIn("FOR UPDATE", cursor.sql)

    def test_memberships_never_union_stale_legacy_primary(self):
        self.assertEqual(host_group_ids(
            _Cursor(multigroup=False), _Settings(), host_id=1, legacy_group_id=7,
        ), (7,))
        self.assertEqual(host_group_ids(
            _Cursor(multigroup=True, memberships=((8,), (9,))),
            _Settings(), host_id=1, legacy_group_id=7,
        ), (8, 9))
        self.assertEqual(host_group_ids(
            _Cursor(multigroup=True), _Settings(), host_id=1, legacy_group_id=7,
        ), ())

    def test_membership_snapshot_and_permissions(self):
        first = membership_snapshot("host-a", ("prod", "proxy"))
        self.assertEqual(first, membership_snapshot("host-a", ("proxy", "prod")))
        self.assertNotEqual(first.snapshot_sha256, membership_snapshot("host-b", ("prod", "proxy")).snapshot_sha256)
        with self.assertRaises(HubHostGroupError):
            membership_snapshot("host-a", ("prod", "prod"))
        read_actor = HubHostGroupActor("reader", (HOST_GROUP_READ_PERMISSION,))
        HubHostGroupAdmin._authorize(read_actor, write=False)
        with self.assertRaises(PermissionError):
            HubHostGroupAdmin._authorize(read_actor, write=True)
        HubHostGroupAdmin._authorize(
            HubHostGroupActor("writer", (HOST_GROUP_WRITE_PERMISSION,)), write=True,
        )

    def test_empty_scope_is_rejected(self):
        admin = self._admin()
        with self.assertRaisesRegex(
            HubBreakGlassAdminError,
            "no valid hosts",
        ):
            admin._resolve_scope_rows(
                _Cursor(hosts=()),
                BreakGlassScope("all"),
                lock=False,
            )

    def test_invalid_expected_snapshot_is_rejected_before_database_access(self):
        admin = object.__new__(HubBreakGlassAdmin)
        admin.settings = _Settings()
        admin.database = None
        actor = HubBreakGlassActor(
            "issuer",
            (BREAK_GLASS_WRITE_PERMISSION,),
        )
        with self.assertRaisesRegex(
            HubBreakGlassAdminError,
            "snapshot SHA",
        ):
            admin.issue_grant(
                actor,
                scope=BreakGlassScope("all"),
                public_key="not reached",
                source_cidrs=["10.0.0.0/8"],
                reason="not reached",
                ttl_seconds=3600,
                expected_target_sha256="bad",
            )


    def test_group_and_all_require_explicit_blast_radius_confirmation(self):
        admin = object.__new__(HubBreakGlassAdmin)
        admin.settings = _Settings()
        admin.database = None
        actor = HubBreakGlassActor(
            "issuer",
            (BREAK_GLASS_WRITE_PERMISSION,),
        )
        expected = "a" * 64
        for scope in (
            BreakGlassScope("group", group_code="prod"),
            BreakGlassScope("all"),
        ):
            with self.subTest(scope=scope), self.assertRaisesRegex(
                HubBreakGlassAdminError,
                "blast-radius confirmation",
            ):
                admin.issue_grant(
                    actor,
                    scope=scope,
                    public_key="not reached",
                    source_cidrs=["10.0.0.0/8"],
                    reason="not reached",
                    ttl_seconds=3600,
                    expected_target_sha256=expected,
                )



    def test_ttl_seconds_requires_real_positive_integer(self):
        admin = object.__new__(HubBreakGlassAdmin)
        admin.settings = _Settings()
        admin.database = None
        actor = HubBreakGlassActor(
            "issuer",
            (BREAK_GLASS_WRITE_PERMISSION,),
        )
        for value in (True, 0, -1, 3600.5, "3600"):
            with self.subTest(value=value), self.assertRaisesRegex(
                HubBreakGlassAdminError,
                "positive integer",
            ):
                admin.issue_grant(
                    actor,
                    scope=BreakGlassScope("host", machine_id="machine-1"),
                    public_key="not reached",
                    source_cidrs=["10.0.0.0/8"],
                    reason="not reached",
                    ttl_seconds=value,
                    expected_target_sha256="a" * 64,
                )



if __name__ == "__main__":
    unittest.main()
