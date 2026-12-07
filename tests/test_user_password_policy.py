from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.app import network_lists
from libs.app.menus.app_30_ssh import user_password_policy as upp
from libs.app.menus.app_30_ssh import menu_user_password_policy as upp_menu


class UserPasswordPolicyMenuTests(unittest.TestCase):
    @staticmethod
    def _screen():
        screen = upp_menu.menu_user_password_policy()
        screen._mData = SimpleNamespace(
            selectedUser=SimpleNamespace(userName="alice")
        )
        return screen

    def test_parent_rows_show_mode_and_counts_only(self):
        screen = self._screen()
        policy = upp.UserPasswordPolicy(
            upp.MODE_SOURCES,
            ("lan",),
            ("203.0.113.10/32",),
        )
        networks = network_lists.NetworkLists({
            "lan": tuple(f"192.0.2.{idx}/32" for idx in range(1, 21)),
            "vpn": ("10.8.88.0/23",),
        })
        resolved = networks.resolve(policy.source_lists, policy.sources)
        with (
            patch.object(upp_menu, "load_policy", return_value=policy),
            patch.object(upp_menu, "load_network_lists", return_value=networks),
            patch.object(upp_menu, "resolve_sources", return_value=resolved),
            patch.object(upp_menu, "live_status", return_value="effective"),
            patch.object(upp_menu, "totp_user_enabled", return_value=False),
        ):
            screen.onShowMenu()

        by_choice = {
            item.choice: item
            for item in screen.menu
            if getattr(item, "choice", "")
        }
        self.assertEqual(
            by_choice["refs"].atRight,
            upp_menu.TXT_ROOT_SELECTED_LIST_COUNT.format(count=1),
        )
        self.assertEqual(
            by_choice["direct"].atRight,
            upp_menu.TXT_ROOT_CIDR_COUNT.format(count=1),
        )
        self.assertEqual(
            by_choice["mode"].atRight,
            upp_menu.TXT_USER_AUTH_MODE_SOURCES,
        )
        self.assertNotIn("192.0.2.", by_choice["refs"].atRight)

    def test_direct_sources_use_shared_ip_editor(self):
        screen = self._screen()
        policy = upp.UserPasswordPolicy(
            upp.MODE_INHERIT,
            (),
            ("203.0.113.10/32",),
        )
        replacement = ("203.0.113.10/32", "2001:db8::1/128")
        with (
            patch.object(upp_menu, "load_policy", return_value=policy),
            patch.object(
                upp_menu,
                "edit_ip_cidr_list",
                return_value=replacement,
            ) as editor,
            patch.object(upp_menu, "save_policy") as save,
        ):
            result = screen.edit_direct(SimpleNamespace())

        self.assertIsNotNone(result)
        editor.assert_called_once_with(
            policy.sources,
            title=upp_menu.TXT_USER_AUTH_DIRECT_TITLE.format(user="alice"),
            allowEmpty=True,
        )
        saved = save.call_args.args[1]
        self.assertEqual(saved.sources, replacement)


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

    def test_managed_dropin_precedes_common_distro_overrides(self):
        with patch.object(upp.pwd, "getpwnam", return_value=self._user()):
            path = upp.managed_sshd_path("alice")
            legacy = upp.legacy_sshd_path("alice")
        self.assertEqual(path.name, "02-jb-sys-apps-user-alice.conf")
        self.assertEqual(legacy.name, "90-jb-user-alice.conf")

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

    def test_save_sources_rejects_active_totp(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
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
                    upp.save_policy("alice", policy, paths)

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
                    "pubkeyauthentication yes",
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
