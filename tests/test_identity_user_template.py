from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
import json
import unittest
from unittest.mock import patch

from libs.JBLibs.ssh_security import (
    AdminAccountState,
    AuthorizedKeyEntry,
    PasswordState,
    SshEffectiveConfig,
    TotpState,
)
from libs.JBLibs.desired_state import parse_document

from libs.app import identity_user_template as identity
from libs.app.menus.app_30_ssh.user_access_policy import (
    AccessAxisPolicy,
    MODE_CIDR,
    MODE_OFF,
    UserAccessPolicy,
)


class IdentityUserTemplateTests(unittest.TestCase):
    def _user(self):
        return SimpleNamespace(
            pw_name="dvestezar",
            pw_uid=1000,
            pw_gid=1000,
            pw_dir="/home/dvestezar",
            pw_shell="/bin/bash",
        )

    def _totp(self):
        return TotpState(
            package_installed=True,
            pam_module_installed=True,
            pam_sshd_enabled=True,
            user_secret_present=True,
            user_secret_safe=True,
            pam_sshd_required=True,
        )

    def _admin(self):
        return AdminAccountState(
            username="dvestezar",
            uid=1000,
            uid0=False,
            sudo_group=True,
            effective_sudo=True,
            sudo_nopasswd_managed=False,
            authorized_keys=1,
            password=PasswordState("P", True, False),
            totp=self._totp(),
            effective_ssh=SshEffectiveConfig(),
        )

    def _key(self):
        return AuthorizedKeyEntry(
            line_no=1,
            key_type="ssh-ed25519",
            fingerprint="SHA256:TEST",
            comment="admin",
            options='from="10.8.88.0/23"',
            line='from="10.8.88.0/23" ssh-ed25519 AAAATEST admin',
            valid=True,
        )

    def _policy(self):
        return UserAccessPolicy(
            password=AccessAxisPolicy(
                MODE_CIDR,
                ("vpn",),
                ("192.168.88.10/32",),
            ),
            public_key=AccessAxisPolicy(MODE_OFF),
            password_totp=True,
        )

    def _patches(self):
        return (
            patch.object(identity.pwd, "getpwnam", return_value=self._user()),
            patch.object(
                identity.grp,
                "getgrgid",
                return_value=SimpleNamespace(gr_name="users"),
            ),
            patch.object(
                identity.grp,
                "getgrall",
                return_value=[
                    SimpleNamespace(gr_name="sudo", gr_mem=["dvestezar"]),
                    SimpleNamespace(gr_name="dialout", gr_mem=["dvestezar"]),
                    SimpleNamespace(gr_name="docker", gr_mem=["dvestezar"]),
                    SimpleNamespace(
                        gr_name=identity.PASSWORD_TOTP_GROUP,
                        gr_mem=["dvestezar"],
                    ),
                ],
            ),
            patch.object(identity, "effective_sudo", return_value=True),
            patch.object(
                identity,
                "inspect_admin_accounts",
                return_value=(self._admin(),),
            ),
            patch.object(
                identity,
                "password_state",
                return_value=PasswordState("P", True, False),
            ),
            patch.object(identity, "totp_state", return_value=self._totp()),
            patch.object(identity, "key_totp_user_enabled", return_value=False),
            patch.object(identity, "password_user_enabled", return_value=True),
            patch.object(
                identity,
                "load_user_access_policy",
                return_value=self._policy(),
            ),
            patch.object(
                identity,
                "resolve_axis_sources",
                return_value=("10.8.88.0/23", "192.168.88.10/32"),
            ),
            patch.object(
                identity,
                "list_authorized_keys",
                return_value=(self._key(),),
            ),
            patch.object(
                identity,
                "user_access_live_status",
                return_value="effective",
            ),
        )

    def test_export_is_valid_inert_desired_state_without_secrets(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], \
             patches[4], patches[5], patches[6], patches[7], \
             patches[8], patches[9], patches[10], patches[11], patches[12]:
            exported = identity.export_user_template(
                "dvestezar",
                now=datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc),
            )

        self.assertTrue(exported.portable)
        document = parse_document(exported.document)
        self.assertEqual(
            document.targets[0].selectors[0].value,
            "__template__:identity.user:dvestezar",
        )
        operation = exported.document["targets"][0]["operations"][0]
        self.assertEqual(operation["capability"], "identity.user")
        params = operation["params"]
        self.assertTrue(params["privilege"]["sudo"])
        self.assertTrue(params["privilege"]["dialout"])
        self.assertEqual(params["account"]["groups"]["ensure"], ["docker"])
        self.assertEqual(params["totp"]["mode"], "password+totp")
        self.assertEqual(
            params["totp"]["secret_policy"],
            identity.SECRET_KEEP_LOCAL,
        )
        self.assertEqual(
            params["password"]["secret_policy"],
            identity.SECRET_KEEP_LOCAL,
        )
        self.assertEqual(
            params["ssh"]["access"]["password"]["mode"],
            MODE_CIDR,
        )
        self.assertEqual(
            params["ssh"]["access"]["password"]["resolved_sources"],
            ["10.8.88.0/23", "192.168.88.10/32"],
        )
        raw = exported.to_json()
        self.assertNotIn("PRIVATE KEY", raw)
        self.assertNotIn("password_hash", raw)
        self.assertNotIn("totp_secret", raw)
        self.assertIn("ssh-key-", raw)
        self.assertIn("AAAATEST", raw)

    def test_invalid_key_or_inherit_marks_template_nonportable(self):
        policy = UserAccessPolicy(
            password=AccessAxisPolicy("inherit"),
            public_key=AccessAxisPolicy("inherit"),
            password_totp=False,
        )
        invalid = AuthorizedKeyEntry(
            line_no=1,
            key_type="UNKNOWN",
            fingerprint="",
            comment="",
            options="",
            line="broken key data",
            valid=False,
        )
        patches = list(self._patches())
        patches[8] = patch.object(
            identity,
            "password_user_enabled",
            return_value=False,
        )
        patches[9] = patch.object(
            identity,
            "load_user_access_policy",
            return_value=policy,
        )
        patches[11] = patch.object(
            identity,
            "list_authorized_keys",
            return_value=(invalid,),
        )
        with patches[0], patches[1], patches[2], patches[3], \
             patches[4], patches[5], patches[6], patches[7], \
             patches[8], patches[9], patches[10], patches[11], patches[12]:
            exported = identity.export_user_template("dvestezar")

        self.assertFalse(exported.portable)
        self.assertTrue(
            any("inherits host-global" in warning for warning in exported.warnings)
        )
        self.assertTrue(
            any("could not be parsed" in warning for warning in exported.warnings)
        )

    def test_pending_access_policy_refuses_export(self):
        patches = list(self._patches())
        patches[12] = patch.object(
            identity,
            "user_access_live_status",
            return_value="pending",
        )
        with patches[0], patches[1], patches[2], patches[3], \
             patches[4], patches[5], patches[6], patches[7], \
             patches[8], patches[9], patches[10], patches[11], patches[12]:
            with self.assertRaises(identity.IdentityUserTemplateError) as ctx:
                identity.export_user_template("dvestezar")
        self.assertIn("not effective", str(ctx.exception))

    def test_bind_template_requires_portable_and_does_not_mutate_source(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], \
             patches[4], patches[5], patches[6], patches[7], \
             patches[8], patches[9], patches[10], patches[11], patches[12]:
            exported = identity.export_user_template("dvestezar")

        source = json.loads(exported.to_json())
        bound = identity.bind_template_document(
            source,
            "machine-123",
        )
        self.assertEqual(
            source["targets"][0]["selectors"][0]["value"],
            "__template__:identity.user:dvestezar",
        )
        self.assertEqual(
            bound["targets"][0]["selectors"],
            [{"kind": "device", "value": "machine-123"}],
        )
        self.assertEqual(bound["metadata"]["binding"], "bound")
        self.assertEqual(bound["metadata"]["bound_device_id"], "machine-123")

    def test_bind_refuses_nonportable_template_by_default(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], \
             patches[4], patches[5], patches[6], patches[7], \
             patches[8], patches[9], patches[10], patches[11], patches[12]:
            exported = identity.export_user_template("dvestezar")
        raw = json.loads(exported.to_json())
        raw["metadata"]["portable"] = False
        raw["metadata"]["warnings"] = ["drift"]
        with self.assertRaises(identity.IdentityUserTemplateError):
            identity.bind_template_document(raw, "machine-123")

    def test_save_load_roundtrip_is_atomic_local_template(self):
        from pathlib import Path
        import tempfile

        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3], \
             patches[4], patches[5], patches[6], patches[7], \
             patches[8], patches[9], patches[10], patches[11], patches[12]:
            exported = identity.export_user_template("dvestezar")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dvestezar.json"
            saved = identity.save_user_template(exported, path=path)
            loaded = identity.load_user_template(saved)
        self.assertEqual(
            loaded["targets"][0]["operations"][0]["subject"],
            "dvestezar",
        )

    def test_root_export_is_refused(self):
        with self.assertRaises(identity.IdentityUserTemplateError):
            identity.export_user_template("root")

    def test_json_export_is_deterministic_for_same_snapshot_and_time(self):
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3],              patches[4], patches[5], patches[6], patches[7],              patches[8], patches[9], patches[10], patches[11], patches[12]:
            one = identity.export_user_template(
                "dvestezar",
                now=datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc),
            )
        patches = self._patches()
        with patches[0], patches[1], patches[2], patches[3],              patches[4], patches[5], patches[6], patches[7],              patches[8], patches[9], patches[10], patches[11], patches[12]:
            two = identity.export_user_template(
                "dvestezar",
                now=datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc),
            )
        self.assertEqual(
            json.loads(one.to_json()),
            json.loads(two.to_json()),
        )


if __name__ == "__main__":
    unittest.main()
