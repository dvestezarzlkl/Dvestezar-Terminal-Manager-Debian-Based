from __future__ import annotations

from contextlib import ExitStack, nullcontext
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from libs.app import break_glass_local as local
from libs.app.break_glass import BreakGlassScope, build_grant
from libs.app.break_glass_store import (
    LocalBreakGlassRecord,
    STATUS_ACTIVE,
    STATUS_APPLYING,
    STATUS_PENDING,
    STATUS_REVOKED,
)


NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
PUBLIC_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
    "breakglass@example"
)


def _grant():
    return build_grant(
        grant_id=UUID("12345678-1234-5678-90ab-cdef12345678"),
        scope=BreakGlassScope("host", machine_id="machine-1"),
        public_key=PUBLIC_KEY,
        source_cidrs=["10.8.88.0/23"],
        requested_by="jan.zednik",
        reason="Emergency recovery",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=2),
    )


def _record(status=STATUS_PENDING):
    return LocalBreakGlassRecord(
        grant=_grant(),
        status=status,
        applied_at=(NOW + timedelta(minutes=1)) if status == STATUS_ACTIVE else None,
    )


class BreakGlassLocalLifecycleTests(unittest.TestCase):
    def test_policy_is_password_off_key_cidr_only(self):
        grant = _grant()
        policy = local._policy(grant)
        self.assertEqual(policy.password.mode, local.MODE_OFF)
        self.assertEqual(policy.public_key.mode, local.MODE_CIDR)
        self.assertEqual(policy.public_key.sources, grant.source_cidrs)
        self.assertFalse(policy.password_totp)

    def test_apply_builds_new_locked_admin_and_marks_active(self):
        pending = _record(STATUS_PENDING)
        applying = _record(STATUS_APPLYING)
        events = []
        owned = SimpleNamespace(
            pw_uid=1234,
            pw_dir=f"/home/{pending.grant.username}",
            pw_shell="/bin/bash",
            pw_gecos=f"SysApps break-glass {pending.grant.grant_id}",
        )
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(local, "ensure_expiry_timer"),
            patch.object(local, "break_glass_lock", return_value=nullcontext()),
            patch.object(local, "get_record", return_value=pending),
            patch.object(local, "begin_apply", return_value=applying),
            patch.object(local.pwd, "getpwnam", side_effect=[KeyError, owned, owned]),
            patch.object(local, "create_locked_system_user", side_effect=lambda *a, **k: events.append("create") or True),
            patch.object(local, "ensure_authorized_keys", side_effect=lambda *a, **k: events.append("key") or (PUBLIC_KEY,)),
            patch.object(local, "ensure_user_group", side_effect=lambda *a, **k: events.append("sudo") or True),
            patch.object(local, "_set_nopasswd", side_effect=lambda *a, **k: events.append("nopasswd")),
            patch.object(local, "save_policy", side_effect=lambda *a, **k: events.append("save-policy")),
            patch.object(local, "apply_policy", side_effect=lambda *a, **k: events.append("apply-policy") or SimpleNamespace(status="APPLIED")),
            patch.object(local, "password_state", return_value=SimpleNamespace(locked=True)),
            patch.object(local, "authorized_key_count", return_value=1),
            patch.object(local.sshMng, "is_sudoer", return_value=True),
            patch.object(local.sshMng, "has_sudo_nopasswd", return_value=True),
            patch.object(local, "live_status", return_value="effective"),
            patch.object(local, "mark_active") as mark_active,
        ):
            result = local.apply_staged_grant(
                machine_id="machine-1",
                grant_id=pending.grant.grant_id,
                now=NOW + timedelta(minutes=1),
                clock=lambda: NOW + timedelta(minutes=1),
            )
        self.assertEqual(result.status, "APPLIED")
        self.assertEqual(
            events,
            ["create", "key", "sudo", "nopasswd", "save-policy", "apply-policy"],
        )
        mark_active.assert_called_once()

    def test_preexisting_collision_never_revokes_unowned_account(self):
        pending = _record(STATUS_PENDING)
        applying = _record(STATUS_APPLYING)
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(local, "ensure_expiry_timer"),
            patch.object(local, "break_glass_lock", return_value=nullcontext()),
            patch.object(local, "get_record", return_value=pending),
            patch.object(local, "begin_apply", return_value=applying),
            patch.object(local.pwd, "getpwnam", return_value=SimpleNamespace(
                pw_uid=2222,
                pw_dir="/srv/unrelated",
                pw_shell="/bin/bash",
                pw_gecos="not ours",
            )),
            patch.object(local, "create_locked_system_user") as create,
            patch.object(local, "revoke_record_artifacts") as revoke,
            patch.object(local, "mark_apply_rolled_back") as rolled,
        ):
            with self.assertRaises(local.BreakGlassLocalError):
                local.apply_staged_grant(
                    machine_id="machine-1",
                    grant_id=pending.grant.grant_id,
                    now=NOW + timedelta(minutes=1),
                    clock=lambda: NOW + timedelta(minutes=1),
                )
        create.assert_not_called()
        revoke.assert_not_called()
        rolled.assert_called_once()

    def test_revoke_expires_account_before_cleanup(self):
        record = _record(STATUS_ACTIVE)
        events = []
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(local, "userExists", side_effect=[True, False]),
            patch.object(local, "expire_system_user", side_effect=lambda u: events.append("expire") or True),
            patch.object(local, "terminate_system_user_sessions", side_effect=lambda u: events.append("sessions") or True),
            patch.object(local, "_clear_authorized_keys", side_effect=lambda u: events.append("keys")),
            patch.object(local, "_set_nopasswd", side_effect=lambda u, e: events.append("nopasswd-off")),
            patch.object(local, "remove_system_user", side_effect=lambda *a, **k: events.append("userdel") or True),
            patch.object(local, "remove_policy_artifacts", side_effect=lambda u: events.append("policy")),
        ):
            local.revoke_record_artifacts(record)
        self.assertEqual(
            events,
            ["expire", "sessions", "keys", "nopasswd-off", "userdel", "policy"],
        )

    def test_revoke_keeps_restrictive_policy_when_hard_deny_and_delete_fail(self):
        record = _record(STATUS_ACTIVE)
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(local, "userExists", return_value=True),
            patch.object(local, "expire_system_user", side_effect=RuntimeError("expire")),
            patch.object(local, "terminate_system_user_sessions"),
            patch.object(local, "_clear_authorized_keys"),
            patch.object(local, "_set_nopasswd"),
            patch.object(local, "remove_system_user", side_effect=RuntimeError("delete")),
            patch.object(local, "remove_policy_artifacts") as remove_policy,
        ):
            with self.assertRaises(local.BreakGlassRevokeError) as ctx:
                local.revoke_record_artifacts(record)
        remove_policy.assert_not_called()
        self.assertIn("PolicyCleanupDeferred", ctx.exception.failures)

    def test_timer_install_failure_prevents_apply_state_transition(self):
        pending = _record(STATUS_PENDING)
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(
                local,
                "ensure_expiry_timer",
                side_effect=RuntimeError("systemd unavailable"),
            ),
            patch.object(local, "begin_apply") as begin,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "systemd unavailable",
            ):
                local.apply_staged_grant(
                    machine_id="machine-1",
                    grant_id=pending.grant.grant_id,
                    now=NOW + timedelta(minutes=1),
                )
        begin.assert_not_called()

    def test_expiry_rechecked_before_marking_active(self):
        pending = _record(STATUS_PENDING)
        applying = _record(STATUS_APPLYING)
        owned = SimpleNamespace(
            pw_uid=1234,
            pw_dir=f"/home/{pending.grant.username}",
            pw_shell="/bin/bash",
            pw_gecos=f"SysApps break-glass {pending.grant.grant_id}",
        )
        with ExitStack() as stack:
            stack.enter_context(patch.object(local.os, "geteuid", return_value=0))
            stack.enter_context(patch.object(local, "ensure_expiry_timer"))
            stack.enter_context(
                patch.object(local, "break_glass_lock", return_value=nullcontext())
            )
            stack.enter_context(patch.object(local, "get_record", return_value=pending))
            stack.enter_context(patch.object(local, "begin_apply", return_value=applying))
            stack.enter_context(
                patch.object(local.pwd, "getpwnam", side_effect=[KeyError, owned, owned])
            )
            stack.enter_context(
                patch.object(local, "create_locked_system_user", return_value=True)
            )
            stack.enter_context(
                patch.object(local, "ensure_authorized_keys", return_value=(PUBLIC_KEY,))
            )
            stack.enter_context(patch.object(local, "ensure_user_group", return_value=True))
            stack.enter_context(patch.object(local, "_set_nopasswd"))
            stack.enter_context(patch.object(local, "save_policy"))
            stack.enter_context(
                patch.object(
                    local,
                    "apply_policy",
                    return_value=SimpleNamespace(status="APPLIED"),
                )
            )
            stack.enter_context(
                patch.object(
                    local,
                    "password_state",
                    return_value=SimpleNamespace(locked=True),
                )
            )
            stack.enter_context(patch.object(local, "authorized_key_count", return_value=1))
            stack.enter_context(patch.object(local.sshMng, "is_sudoer", return_value=True))
            stack.enter_context(
                patch.object(local.sshMng, "has_sudo_nopasswd", return_value=True)
            )
            stack.enter_context(patch.object(local, "live_status", return_value="effective"))
            revoke = stack.enter_context(patch.object(local, "revoke_record_artifacts"))
            stack.enter_context(patch.object(local, "mark_apply_rolled_back"))
            mark_active = stack.enter_context(patch.object(local, "mark_active"))
            with self.assertRaises(local.BreakGlassLocalError):
                local.apply_staged_grant(
                    machine_id="machine-1",
                    grant_id=pending.grant.grant_id,
                    now=NOW + timedelta(minutes=1),
                    clock=lambda: pending.grant.expires_at,
                )
        revoke.assert_called_once()
        mark_active.assert_not_called()

    def test_local_revoke_pending_never_touches_account_artifacts(self):
        pending = _record(STATUS_PENDING)
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(local, "break_glass_lock", return_value=nullcontext()),
            patch.object(local, "get_record", return_value=pending),
            patch.object(local, "revoke_record_artifacts") as revoke,
            patch.object(local, "mark_revoked") as mark,
        ):
            result = local.revoke_local_grant(
                machine_id="machine-1",
                grant_id=pending.grant.grant_id,
                now=NOW + timedelta(minutes=1),
            )
        self.assertEqual(result.status, "REVOKED")
        revoke.assert_not_called()
        mark.assert_called_once()

    def test_active_no_change_checks_current_ttl(self):
        active = _record(STATUS_ACTIVE)
        with (
            patch.object(local.os, "geteuid", return_value=0),
            patch.object(local, "ensure_expiry_timer"),
            patch.object(local, "break_glass_lock", return_value=nullcontext()),
            patch.object(local, "get_record", return_value=active),
            patch.object(local, "_verify_active") as verify,
            patch.object(local, "mark_live_error") as mark_error,
        ):
            with self.assertRaises(Exception):
                local.apply_staged_grant(
                    machine_id="machine-1",
                    grant_id=active.grant.grant_id,
                    now=NOW + timedelta(minutes=1),
                    clock=lambda: active.grant.expires_at,
                )
        verify.assert_not_called()
        mark_error.assert_called_once()


if __name__ == "__main__":
    unittest.main()
