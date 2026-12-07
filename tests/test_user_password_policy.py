from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.app import network_lists
from libs.app.menus.app_30_ssh import user_password_policy as upp


class UserPasswordPolicyTests(unittest.TestCase):
    def _paths(self, root: Path) -> upp.UserPasswordPolicyPaths:
        return upp.UserPasswordPolicyPaths(
            desired_dir=root / "etc" / "jb_sys_apps" / "ssh_user_password",
            sshd_dir=root / "etc" / "ssh" / "sshd_config.d",
            backups=root / "backups",
        )

    @staticmethod
    def _user():
        return SimpleNamespace(
            pw_name="alice",
            pw_uid=1000,
            pw_gid=1000,
            pw_dir="/home/alice",
            pw_shell="/bin/bash",
        )

    def _network_cfg(self):
        return network_lists.NetworkLists({
            "lan": ("192.168.10.0/24",),
            "vpn": ("10.8.88.0/23",),
        })

    def test_sources_render_password_allow_then_key_only_fallback(self):
        policy = upp.UserPasswordPolicy(
            upp.MODE_SOURCES,
            ("lan",),
            ("10.8.88.10/32",),
        )
        with (
            patch.object(upp.pwd, "getpwnam", return_value=self._user()),
            patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
            patch.object(upp, "totp_user_enabled", return_value=False),
        ):
            rendered = upp.render_sshd("alice", policy)

        self.assertIn(
            "Match User alice Address 192.168.10.0/24,10.8.88.10/32",
            rendered,
        )
        self.assertIn("PasswordAuthentication yes", rendered)
        self.assertIn("AuthenticationMethods any", rendered)
        self.assertLess(
            rendered.index("Match User alice Address"),
            rendered.index("\nMatch User alice\n"),
        )
        fallback = rendered.split("\nMatch User alice\n", 1)[1]
        self.assertIn("PasswordAuthentication no", fallback)
        self.assertIn("AuthenticationMethods publickey", fallback)

    def test_disabled_render_is_key_only(self):
        with patch.object(upp.pwd, "getpwnam", return_value=self._user()):
            rendered = upp.render_sshd(
                "alice",
                upp.UserPasswordPolicy(upp.MODE_DISABLED),
            )
        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("KbdInteractiveAuthentication no", rendered)
        self.assertIn("AuthenticationMethods publickey", rendered)

    def test_disabled_mode_remains_recoverable_with_missing_named_list(self):
        policy = upp.UserPasswordPolicy(
            upp.MODE_DISABLED,
            ("deleted-list",),
            (),
        )
        with patch.object(upp.pwd, "getpwnam", return_value=self._user()):
            rendered = upp.render_sshd("alice", policy)
        self.assertIn("PasswordAuthentication no", rendered)

    def test_sources_reject_zero_prefix(self):
        policy = upp.UserPasswordPolicy(
            upp.MODE_SOURCES,
            (),
            ("0.0.0.0/0",),
        )
        with (
            patch.object(upp.pwd, "getpwnam", return_value=self._user()),
            patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
        ):
            with self.assertRaisesRegex(upp.UserPasswordPolicyError, "/0"):
                upp.resolve_sources(policy)

    def test_sources_conflict_with_active_totp(self):
        policy = upp.UserPasswordPolicy(
            upp.MODE_SOURCES,
            ("lan",),
            (),
        )
        with (
            patch.object(upp.pwd, "getpwnam", return_value=self._user()),
            patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
            patch.object(upp, "totp_user_enabled", return_value=True),
        ):
            with self.assertRaisesRegex(upp.UserPasswordPolicyError, "TOTP"):
                upp.render_sshd("alice", policy)

    def test_desired_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            policy = upp.UserPasswordPolicy(
                upp.MODE_SOURCES,
                ("lan",),
                ("203.0.113.10/32",),
            )
            with (
                patch.object(upp.pwd, "getpwnam", return_value=self._user()),
                patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
            ):
                upp.save_policy("alice", policy, paths)
                loaded = upp.load_policy("alice", paths)

            self.assertEqual(loaded, policy)
            raw = json.loads(
                (paths.desired_dir / "alice.json").read_text(encoding="utf-8")
            )
            self.assertEqual(raw["mode"], upp.MODE_SOURCES)
            self.assertEqual(raw["source_lists"], ["lan"])

    def test_legacy_disabled_file_is_adopted_as_desired_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_dir.mkdir(parents=True)
            (paths.sshd_dir / "90-jb-user-alice.conf").write_text(
                "Match User alice\n"
                "    PasswordAuthentication no\n"
                "    PubkeyAuthentication yes\n"
                "    KbdInteractiveAuthentication yes\n"
                "    AuthenticationMethods publickey,keyboard-interactive\n",
                encoding="utf-8",
            )
            with patch.object(upp.pwd, "getpwnam", return_value=self._user()):
                loaded = upp.load_policy("alice", paths)
            self.assertEqual(loaded.mode, upp.MODE_DISABLED)

    def test_disabled_apply_requires_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            with (
                patch.object(upp.pwd, "getpwnam", return_value=self._user()),
                patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
                patch.object(upp, "authorized_key_count", return_value=0),
            ):
                with self.assertRaisesRegex(upp.UserPasswordPolicyError, "enabled SSH key"):
                    upp.apply_policy(
                        "alice",
                        upp.UserPasswordPolicy(upp.MODE_DISABLED),
                        paths=paths,
                    )

    def test_validate_sources_checks_allowed_and_denied_effective_state(self):
        policy = upp.UserPasswordPolicy(
            upp.MODE_SOURCES,
            ("lan",),
            (),
        )

        def runner(args, check=False, timeout=20):
            if args[:3] == ["sshd", "-T", "-C"]:
                addr = args[3].split("addr=", 1)[1]
                allowed = addr.startswith("192.168.10.")
                stdout = "\n".join([
                    f"passwordauthentication {'yes' if allowed else 'no'}",
                    "kbdinteractiveauthentication no",
                    f"authenticationmethods {'any' if allowed else 'publickey'}",
                ])
                return SimpleNamespace(returncode=0, stdout=stdout, stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with (
            patch.object(upp.pwd, "getpwnam", return_value=self._user()),
            patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
            patch.object(upp, "totp_user_enabled", return_value=False),
        ):
            upp.validate_effective("alice", policy, runner=runner)

    def test_inherit_apply_removes_managed_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_dir.mkdir(parents=True)
            live = paths.sshd_dir / "90-jb-user-alice.conf"
            live.write_text(
                "Match User alice\n    PasswordAuthentication no\n",
                encoding="utf-8",
            )
            calls = []

            def runner(args, check=False, timeout=20):
                calls.append(args)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with (
                patch.object(upp.pwd, "getpwnam", return_value=self._user()),
                patch.object(upp, "load_network_lists", return_value=self._network_cfg()),
            ):
                result = upp.apply_policy(
                    "alice",
                    upp.UserPasswordPolicy(upp.MODE_INHERIT),
                    paths=paths,
                    runner=runner,
                )

            self.assertEqual(result.status, "APPLIED")
            self.assertFalse(live.exists())
            self.assertTrue(any(args[:2] == ["sshd", "-t"] for args in calls))


if __name__ == "__main__":
    unittest.main()
