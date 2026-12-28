from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)
from libs.JBLibs.ssh_authorized_keys import AuthorizedKeysSnapshot
from libs.JBLibs.ssh_security import PasswordState

from libs.app import identity_user_handler as handler
from libs.app.menus.app_30_ssh.user_access_policy import (
    AccessAxisPolicy,
    MODE_ANY,
    MODE_OFF,
    UserAccessPolicy,
)


class IdentityUserHandlerTests(unittest.TestCase):
    def _access(self):
        return UserAccessPolicy(
            password=AccessAxisPolicy(MODE_ANY),
            public_key=AccessAxisPolicy(MODE_OFF),
            password_totp=False,
        )

    def _operation(self, **overrides):
        params = {
            "account": {
                "home": "/home/alice",
                "shell": "/bin/bash",
                "primary_group": "users",
                "groups": {
                    "mode": "ensure",
                    "ensure": ["docker"],
                },
            },
            "privilege": {
                "sudo": False,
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
                "authorized_keys": {
                    "mode": "ensure",
                    "keys": [],
                },
                "access": {
                    "password": {
                        "mode": "any",
                        "source_lists": [],
                        "sources": [],
                        "resolved_sources": [],
                    },
                    "public_key": {
                        "mode": "off",
                        "source_lists": [],
                        "sources": [],
                        "resolved_sources": [],
                    },
                    "password_totp": False,
                },
            },
        }
        for key, value in overrides.items():
            params[key] = value
        return Operation(
            operation_id="identity.user:alice",
            capability="identity.user",
            action="ensure",
            subject="alice",
            params=params,
        )

    def _state(self, **changes):
        values = {
            "username": "alice",
            "home": "/home/alice",
            "primary_group": "users",
            "shell": "/bin/bash",
            "groups": ("users",),
            "sudo_group": False,
            "sudo_effective": False,
            "sudo_nopasswd": False,
            "password_has_hash": True,
            "password_locked": False,
            "key_fingerprints": (),
            "access": self._access(),
            "access_status": "effective",
            "totp_secret_ready": False,
            "password_totp_required": False,
            "key_totp_enabled": False,
        }
        values.update(changes)
        return handler._PlanState(**values)

    def test_plan_is_guarded_and_reports_only_real_drift(self):
        operation = self._operation()
        current = self._state(shell="/bin/sh")
        identity = handler.IdentityUserHandler()
        with (
            patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()),
            patch.object(handler, "_plan_state", return_value=current),
        ):
            changes = identity.plan(
                operation,
                context=PlanContext(device_id="host-a"),
                resources=ResourceStore(),
            )

        self.assertEqual(len(changes), 1)
        self.assertTrue(changes[0].changed)
        self.assertEqual(changes[0].risk, ChangeRisk.GUARDED)
        self.assertIn("shell", changes[0].reason)
        self.assertIn("groups+1", changes[0].reason)

    def test_home_and_primary_group_are_prerequisites_not_mutations(self):
        operation = self._operation()
        with patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()):
            desired = handler._desired_identity(operation, ResourceStore())

        with self.assertRaises(handler.IdentityUserHandlerError) as home_ctx:
            handler._differences(
                self._state(home="/srv/alice"),
                desired,
            )
        self.assertIn("home migration is not supported", str(home_ctx.exception))

        with self.assertRaises(handler.IdentityUserHandlerError) as group_ctx:
            handler._differences(
                self._state(primary_group="staff"),
                desired,
            )
        self.assertIn(
            "primary-group migration is not supported",
            str(group_ctx.exception),
        )

    def test_generic_groups_cannot_bypass_policy_owned_groups(self):
        operation = self._operation(
            account={
                "home": "/home/alice",
                "shell": "/bin/bash",
                "primary_group": "users",
                "groups": {
                    "mode": "ensure",
                    "ensure": ["sudo"],
                },
            }
        )
        with patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()):
            with self.assertRaises(handler.IdentityUserHandlerError) as ctx:
                handler._desired_identity(operation, ResourceStore())
        self.assertIn("policy-owned group", str(ctx.exception))

    def test_external_sudo_cannot_be_removed_implicitly(self):
        operation = self._operation()
        with patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()):
            desired = handler._desired_identity(operation, ResourceStore())
        with self.assertRaises(handler.IdentityUserHandlerError) as ctx:
            handler._differences(
                self._state(
                    sudo_group=False,
                    sudo_effective=True,
                ),
                desired,
            )
        self.assertIn("external/effective sudo", str(ctx.exception))

    def test_totp_off_refuses_active_destination_binding(self):
        operation = self._operation()
        with patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()):
            desired = handler._desired_identity(operation, ResourceStore())
        with self.assertRaises(handler.IdentityUserHandlerError):
            handler._differences(
                self._state(password_totp_required=True),
                desired,
            )

    def test_password_totp_requires_local_secret_and_binding(self):
        operation = self._operation(
            totp={
                "mode": "password+totp",
                "secret_policy": "keep-local",
                "secret_initialized": True,
                "secret_safe": True,
            },
            ssh={
                "authorized_keys": {"mode": "ensure", "keys": []},
                "access": {
                    "password": {
                        "mode": "any",
                        "source_lists": [],
                        "sources": [],
                        "resolved_sources": [],
                    },
                    "public_key": {
                        "mode": "off",
                        "source_lists": [],
                        "sources": [],
                        "resolved_sources": [],
                    },
                    "password_totp": True,
                },
            },
        )
        with patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()):
            desired = handler._desired_identity(operation, ResourceStore())
        with self.assertRaises(handler.IdentityUserHandlerError) as ctx:
            handler._differences(self._state(), desired)
        self.assertIn("initialize it", str(ctx.exception))

    def test_access_drift_applies_without_fresh_session_ack(self):
        operation = self._operation()
        current = self._state(
            access=UserAccessPolicy(),
            access_status="effective",
        )
        identity = handler.IdentityUserHandler()
        change = Change(
            operation_id=operation.operation_id,
            capability=operation.capability,
            action=operation.action,
            subject=operation.subject,
            before=current,
            after=None,
            risk=ChangeRisk.GUARDED,
            changed=True,
        )
        context = SimpleNamespace(run_id="run-1")
        with (
            patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()),
            patch.object(handler, "ensure_user_group", return_value=True) as ensure_group,
            patch.object(handler, "ensure_authorized_keys") as ensure_keys,
            patch.object(
                handler,
                "apply_policy",
                return_value=SimpleNamespace(status="APPLIED", backup="/tmp/backup"),
            ) as apply_access,
            patch.object(handler, "save_access_policy") as save_access,
        ):
            identity.apply(
                operation,
                change,
                context=context,
                resources=ResourceStore(),
            )
        ensure_group.assert_called_once_with("alice", "docker")
        ensure_keys.assert_called_once_with("alice", ())
        apply_access.assert_called_once()
        save_access.assert_called_once()

    def test_apply_skips_unchanged_sensitive_backends(self):
        operation = self._operation()
        current = self._state()
        identity = handler.IdentityUserHandler()
        change = Change(
            operation_id=operation.operation_id,
            capability=operation.capability,
            action=operation.action,
            subject=operation.subject,
            before=current,
            after=None,
            risk=ChangeRisk.GUARDED,
            changed=True,
        )
        context = SimpleNamespace(run_id="run-2")
        with (
            patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()),
            patch.object(handler, "ensure_user_group", return_value=True) as ensure_group,
            patch.object(handler, "ensure_authorized_keys") as ensure_keys,
            patch.object(handler, "apply_policy") as apply_access,
            patch.object(handler, "save_access_policy") as save_access,
            patch.object(handler.sshMng, "enforce_sudo_nopasswd") as nopass,
            patch.object(handler.sshMng, "lockSystemUserPwd") as lock_pwd,
            patch.object(handler.sshMng, "unlockSystemUserPwd") as unlock_pwd,
        ):
            identity.apply(
                operation,
                change,
                context=context,
                resources=ResourceStore(),
            )

        ensure_group.assert_called_once_with("alice", "docker")
        ensure_keys.assert_called_once_with("alice", ())
        apply_access.assert_not_called()
        save_access.assert_not_called()
        nopass.assert_not_called()
        lock_pwd.assert_not_called()
        unlock_pwd.assert_not_called()

    def test_template_that_removes_all_login_paths_is_refused(self):
        operation = self._operation(
            password={
                "has_password": True,
                "locked": True,
                "secret_policy": "keep-local",
            },
            ssh={
                "authorized_keys": {"mode": "ensure", "keys": []},
                "access": {
                    "password": {
                        "mode": "off",
                        "source_lists": [],
                        "sources": [],
                        "resolved_sources": [],
                    },
                    "public_key": {
                        "mode": "off",
                        "source_lists": [],
                        "sources": [],
                        "resolved_sources": [],
                    },
                    "password_totp": False,
                },
            },
        )
        with patch.object(handler.pwd, "getpwnam", return_value=SimpleNamespace()):
            desired = handler._desired_identity(operation, ResourceStore())
        with self.assertRaises(handler.IdentityUserHandlerError) as ctx:
            handler._differences(self._state(), desired)
        self.assertIn("no supported SSH login path", str(ctx.exception))

    def test_restore_absent_desired_file_rejects_broken_symlink(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "desired.json"
            target.symlink_to(root / "missing-target")
            snapshot = handler._FileSnapshot(
                path=target,
                existed=False,
            )
            with self.assertRaises(handler.IdentityUserHandlerError):
                handler._restore_file(snapshot)

    def test_precondition_requires_exact_planned_state(self):
        operation = self._operation()
        current = self._state()
        snapshot = handler._IdentitySnapshot(
            state=current,
            authorized_keys=AuthorizedKeysSnapshot(
                username="alice",
                ssh_dir=Path("/home/alice/.ssh"),
                path=Path("/home/alice/.ssh/authorized_keys"),
                ssh_dir_existed=True,
                existed=True,
            ),
            desired_v3=handler._FileSnapshot(Path("/tmp/v3"), False),
            desired_v1=handler._FileSnapshot(Path("/tmp/v1"), False),
        )
        change = Change(
            operation_id=operation.operation_id,
            capability=operation.capability,
            action=operation.action,
            subject=operation.subject,
            before=current,
            after=None,
            risk=ChangeRisk.GUARDED,
            changed=True,
        )
        identity = handler.IdentityUserHandler()
        self.assertTrue(
            identity.precondition(
                operation,
                change,
                snapshot,
                context=SimpleNamespace(run_id="run"),
                resources=ResourceStore(),
            )
        )
        drift = handler._IdentitySnapshot(
            state=self._state(shell="/bin/sh"),
            authorized_keys=snapshot.authorized_keys,
            desired_v3=snapshot.desired_v3,
            desired_v1=snapshot.desired_v1,
        )
        self.assertFalse(
            identity.precondition(
                operation,
                change,
                drift,
                context=SimpleNamespace(run_id="run"),
                resources=ResourceStore(),
            )
        )

    def test_rollback_restores_composite_mutations(self):
        operation = self._operation()
        before = self._state()
        snapshot = handler._IdentitySnapshot(
            state=before,
            authorized_keys=AuthorizedKeysSnapshot(
                username="alice",
                ssh_dir=Path("/home/alice/.ssh"),
                path=Path("/home/alice/.ssh/authorized_keys"),
                ssh_dir_existed=True,
                existed=True,
            ),
            desired_v3=handler._FileSnapshot(Path("/tmp/v3"), False),
            desired_v1=handler._FileSnapshot(Path("/tmp/v1"), False),
        )
        identity = handler.IdentityUserHandler()
        identity._runtime[("run-3", operation.operation_id)] = handler._RuntimeMutation(
            access_backup="/managed/backup",
            generic_groups_added=["docker"],
            dialout_added=True,
            sudo_added=True,
        )
        with (
            patch.object(handler, "restore_live_backup") as restore_access,
            patch.object(handler, "_restore_file") as restore_file,
            patch.object(handler, "restore_authorized_keys") as restore_keys,
            patch.object(
                handler,
                "password_state",
                return_value=PasswordState("P", True, False),
            ),
            patch.object(handler.sshMng, "enforce_sudo_nopasswd", return_value=None),
            patch.object(handler.sshMng, "remove_sudo_privileges", return_value=None) as remove_sudo,
            patch.object(handler, "remove_user_group", return_value=True) as remove_group,
            patch.object(handler.sshMng, "getUserShell", return_value="/bin/bash"),
        ):
            identity.rollback(
                operation,
                Change(
                    operation_id=operation.operation_id,
                    capability=operation.capability,
                    action=operation.action,
                    subject=operation.subject,
                    changed=True,
                ),
                snapshot,
                context=SimpleNamespace(run_id="run-3"),
                resources=ResourceStore(),
            )

        restore_access.assert_called_once()
        self.assertEqual(restore_file.call_count, 2)
        restore_keys.assert_called_once_with(snapshot.authorized_keys)
        remove_sudo.assert_called_once_with("alice")
        self.assertEqual(
            [call.args for call in remove_group.call_args_list],
            [("alice", "dialout"), ("alice", "docker")],
        )


if __name__ == "__main__":
    unittest.main()
