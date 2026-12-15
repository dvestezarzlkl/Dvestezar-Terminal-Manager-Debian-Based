from __future__ import annotations

from types import SimpleNamespace
import unittest

from libs.app.managed_user_profile_control import (
    FIELD_AUTHORIZED_KEYS,
    FIELD_CONTACT,
    FIELD_GROUPS,
    FIELD_PASSWORD_SECRET,
    FIELD_SSH_ACCESS,
    FIELD_TOTP_POLICY,
    MODE_DETACH_PENDING,
    MODE_ERROR,
    MODE_LOCAL,
    MODE_TEMPLATE_AUDIT,
    MODE_TEMPLATE_SYNC,
    managed_profile_control,
)


def _cache(mode="TEMPLATE-AUDIT", *, machine_id="machine-1", detach=()):
    assignment = SimpleNamespace(
        username="alice",
        ownership_mode=mode,
        profile_key="admins",
        revision=4,
    )
    return SimpleNamespace(
        machine_id=machine_id,
        assignments=(assignment,),
        detach_requests=tuple(detach),
    )


class ManagedUserProfileControlTests(unittest.TestCase):
    def test_local_and_audit_do_not_lock_managed_fields(self):
        local = managed_profile_control(
            "bob",
            cache=_cache(),
            machine_id="machine-1",
        )
        self.assertEqual(local.mode, MODE_LOCAL)
        self.assertFalse(local.field_locked(FIELD_AUTHORIZED_KEYS))
        self.assertFalse(local.field_locked(FIELD_GROUPS))

        audit = managed_profile_control(
            "alice",
            cache=_cache(MODE_TEMPLATE_AUDIT),
            machine_id="machine-1",
        )
        self.assertEqual(audit.mode, MODE_TEMPLATE_AUDIT)
        self.assertFalse(audit.field_locked(FIELD_SSH_ACCESS))
        self.assertFalse(audit.field_locked(FIELD_GROUPS))

    def test_sync_locks_managed_fields_but_not_keep_local_secrets(self):
        control = managed_profile_control(
            "alice",
            cache=_cache(MODE_TEMPLATE_SYNC),
            machine_id="machine-1",
        )
        self.assertEqual(control.mode, MODE_TEMPLATE_SYNC)
        self.assertTrue(control.field_locked(FIELD_AUTHORIZED_KEYS))
        self.assertTrue(control.field_locked(FIELD_SSH_ACCESS))
        self.assertTrue(control.field_locked(FIELD_TOTP_POLICY))
        self.assertTrue(control.field_locked(FIELD_GROUPS))
        self.assertFalse(control.field_locked(FIELD_PASSWORD_SECRET))
        self.assertFalse(control.field_locked(FIELD_CONTACT))

    def test_detach_pending_remains_locked_until_hub_confirms_local(self):
        control = managed_profile_control(
            "alice",
            cache=_cache(MODE_TEMPLATE_SYNC, detach=("alice",)),
            machine_id="machine-1",
        )
        self.assertEqual(control.mode, MODE_DETACH_PENDING)
        self.assertTrue(control.detach_pending)
        self.assertTrue(control.field_locked(FIELD_AUTHORIZED_KEYS))
        self.assertFalse(control.field_locked(FIELD_PASSWORD_SECRET))

    def test_foreign_or_missing_machine_identity_fails_closed_for_managed_fields(self):
        for machine_id in ("other", ""):
            with self.subTest(machine_id=machine_id):
                control = managed_profile_control(
                    "alice",
                    cache=_cache(MODE_TEMPLATE_SYNC),
                    machine_id=machine_id,
                )
                self.assertEqual(control.mode, MODE_ERROR)
                self.assertTrue(control.field_locked(FIELD_SSH_ACCESS))
                self.assertFalse(control.field_locked(FIELD_PASSWORD_SECRET))

    def test_unknown_ownership_mode_fails_closed(self):
        control = managed_profile_control(
            "alice",
            cache=_cache("FUTURE"),
            machine_id="machine-1",
        )
        self.assertEqual(control.mode, MODE_ERROR)
        self.assertTrue(control.field_locked(FIELD_AUTHORIZED_KEYS))


if __name__ == "__main__":
    unittest.main()
