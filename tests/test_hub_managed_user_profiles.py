from __future__ import annotations

from datetime import datetime
import json
import unittest

from libs.app.hub.managed_user_profiles import (
    HubManagedUserProfileError,
    canonical_template_json,
    list_host_states,
    managed_user_profile_document_hash,
    managed_user_profile_hash,
    validate_hub_safe_template,
)
from libs.app.hub.models import HubManagedUserProfileActor, HubManagedUserProfileHostState
from libs.app.hub.managed_user_profile_admin import (
    HubManagedUserProfileAdmin,
    HubManagedUserProfileAdminError,
)


def _raw(username="alice"):
    return {
        "format": "jb-desired-state",
        "version": 1,
        "metadata": {
            "kind": "identity.user-template",
            "template_version": 1,
            "name": username,
            "portable": True,
        },
        "targets": [
            {
                "selectors": [
                    {
                        "kind": "device",
                        "value": f"__template__:identity.user:{username}",
                    }
                ],
                "operations": [
                    {
                        "id": f"identity.user:{username}",
                        "capability": "identity.user",
                        "action": "ensure",
                        "subject": username,
                        "params": {
                            "account": {
                                "home": f"/home/{username}",
                                "shell": "/bin/bash",
                                "primary_group": username,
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
                                        "mode": "off",
                                        "source_lists": [],
                                        "sources": [],
                                        "resolved_sources": [],
                                    },
                                    "public_key": {
                                        "mode": "any",
                                        "source_lists": [],
                                        "sources": [],
                                        "resolved_sources": [],
                                    },
                                    "password_totp": False,
                                },
                            },
                        },
                    }
                ],
            }
        ],
        "resources": {},
    }


class ManagedUserProfilePureTests(unittest.TestCase):
    def test_hash_is_canonical_and_portable(self):
        raw = _raw()
        reordered = json.loads(json.dumps(raw))
        reordered["metadata"] = dict(reversed(list(reordered["metadata"].items())))
        self.assertEqual(validate_hub_safe_template(raw), "alice")
        self.assertEqual(
            managed_user_profile_hash(raw),
            managed_user_profile_hash(reordered),
        )
        self.assertEqual(
            canonical_template_json(raw),
            canonical_template_json(reordered),
        )

    def test_state_hash_ignores_volatile_export_metadata(self):
        first = _raw()
        first["metadata"]["exported_at"] = "2026-12-11T10:00:00+00:00"
        first["metadata"]["binding"] = "required"
        first["metadata"]["warnings"] = []
        second = json.loads(json.dumps(first))
        second["metadata"]["exported_at"] = "2026-12-11T11:00:00+00:00"
        self.assertNotEqual(
            managed_user_profile_document_hash(first),
            managed_user_profile_document_hash(second),
        )
        self.assertEqual(
            managed_user_profile_hash(first),
            managed_user_profile_hash(second),
        )

    def test_observed_nonportable_state_can_be_hashed_for_drift(self):
        raw = _raw()
        raw["metadata"]["portable"] = False
        raw["metadata"]["warnings"] = ["source state is not portable"]
        with self.assertRaises(Exception):
            managed_user_profile_hash(raw)
        digest = managed_user_profile_hash(raw, require_portable=False)
        self.assertEqual(len(digest), 64)

    def test_secret_policy_must_remain_keep_local(self):
        raw = _raw()
        raw["targets"][0]["operations"][0]["params"]["password"]["secret_policy"] = "copy"
        with self.assertRaisesRegex(HubManagedUserProfileError, "keep-local"):
            validate_hub_safe_template(raw)

    def test_non_public_key_resource_is_rejected(self):
        raw = _raw()
        raw["resources"]["bad"] = {
            "encoding": "text",
            "media_type": "text/plain",
            "value": "private-ish",
        }
        with self.assertRaisesRegex(HubManagedUserProfileError, "public-key"):
            validate_hub_safe_template(raw)

    def test_drift_state_is_derived_not_trusted(self):
        digest = "a" * 64
        base = dict(
            machine_id="m1",
            hostname="host",
            username="alice",
            ownership_mode="TEMPLATE-AUDIT",
            profile_key="admins",
            desired_revision=3,
            desired_sha256=digest,
        )
        self.assertEqual(
            HubManagedUserProfileHostState(**base).drift_state,
            "unknown",
        )
        self.assertEqual(
            HubManagedUserProfileHostState(
                **base, observed_sha256=digest
            ).drift_state,
            "in_sync",
        )
        self.assertEqual(
            HubManagedUserProfileHostState(
                **base, observed_sha256="b" * 64
            ).drift_state,
            "drift",
        )
        local = dict(base)
        local["ownership_mode"] = "LOCAL"
        self.assertEqual(
            HubManagedUserProfileHostState(**local).drift_state,
            "local",
        )


class _Settings:
    prefix = "sysapps_"
    database = "sysapps"

    def validate(self):
        return True, ""


class _Cursor:
    def __init__(self, rows):
        self.rows = rows
        self.sql = ""
        self.params = ()

    def execute(self, sql, params=()):
        self.sql = sql
        self.params = params

    def fetchall(self):
        return self.rows


class ManagedUserProfileStoreTests(unittest.TestCase):
    def test_host_state_read_derives_desired_hash_from_revision(self):
        now = datetime(2026, 12, 11, 10, 0, 0)
        cursor = _Cursor([
            (
                "machine-1", "host-1", "alice", "TEMPLATE-AUDIT",
                "admins", 4, "a" * 64, "b" * 64,
                "admins", 4, "a" * 64, "", 2, 0, now, None,
            )
        ])
        result = list_host_states(cursor, _Settings())
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].drift_state, "drift")
        self.assertIn("managed_user_profile_revisions", cursor.sql)
        self.assertIn("LEFT JOIN", cursor.sql)

    def test_local_mode_can_keep_last_profile_reference_for_audit(self):
        cursor = _Cursor([
            (
                "machine-1", "host-1", "alice", "LOCAL",
                "admins", 4, "a" * 64, "",
                "admins", 4, "a" * 64, "", 2, 0, None,
                datetime(2026, 12, 11, 10, 30, 0),
            )
        ])
        state = list_host_states(cursor, _Settings())[0]
        self.assertEqual(state.profile_key, "admins")
        self.assertEqual(state.drift_state, "local")
        self.assertIsNotNone(state.detached_at)


class ManagedUserProfileAdminPermissionTests(unittest.TestCase):
    def test_write_permission_is_required_before_database_access(self):
        class _NoConnectDatabase:
            pass

        # Constructor must receive the real HubDatabase type; permission helper
        # itself is still independently fail-closed.
        with self.assertRaises(PermissionError):
            HubManagedUserProfileAdmin._actor_subject(
                HubManagedUserProfileActor("viewer", ("identity.profile.read",)),
                write=True,
            )

    def test_sync_enablement_is_reserved_for_later_phase(self):
        actor = HubManagedUserProfileActor(
            "admin", ("identity.profile.write",)
        )
        with self.assertRaisesRegex(
            HubManagedUserProfileAdminError,
            "automatic sync is not enabled",
        ):
            # Validation happens before any DB access.
            admin = object.__new__(HubManagedUserProfileAdmin)
            admin.assign_host(
                actor,
                machine_id="machine-1",
                profile_key="admins",
                ownership_mode="TEMPLATE-SYNC",
                sync_enabled=True,
            )


if __name__ == "__main__":
    unittest.main()
