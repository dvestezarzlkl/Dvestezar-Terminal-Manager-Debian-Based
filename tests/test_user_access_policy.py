from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
from ipaddress import ip_address, ip_network
from pathlib import Path
from types import SimpleNamespace
import tempfile
from time import time
import unittest
from unittest.mock import patch

from libs.JBLibs.term import text_remove_terminal_ASCII_ESC
from libs.app import network_lists
from libs.app.menus.app_30_ssh import user_access_policy as uap
from libs.app.menus.app_30_ssh import menu_user_access_policy as uap_menu
from libs.app.menus.app_30_ssh import ssh_menu as ssh_ui


class UserAccessPolicyTests(unittest.TestCase):
    @staticmethod
    def _user():
        return SimpleNamespace(
            pw_name="alice",
            pw_uid=1000,
            pw_gid=1000,
            pw_dir="/home/alice",
            pw_shell="/bin/bash",
        )

    @staticmethod
    def _network_cfg():
        return network_lists.NetworkLists({
            "lan": ("192.168.10.0/24",),
            "vpn": ("10.8.88.0/23",),
        })

    @staticmethod
    def _paths(root: Path) -> uap.UserAccessPolicyPaths:
        return uap.UserAccessPolicyPaths(
            desired_dir=root / "etc" / "jb_sys_apps" / "ssh_user_access",
            legacy_desired_dir=root / "etc" / "jb_sys_apps" / "ssh_user_password",
            sshd_main=root / "etc" / "ssh" / "sshd_config",
            sshd_dir=root / "etc" / "ssh" / "sshd_config.d",
            backups=root / "backups",
        )

    def test_local_apply_requires_ack_unless_account_is_confirmed_unprivileged(self):
        for uid, sudo, expected in ((1000, False, False), (1000, True, True), (1000, None, True), (0, False, True)):
            with (
                self.subTest(uid=uid, sudo=sudo),
                patch.object(uap.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=uid)),
                patch.object(uap, "effective_sudo", return_value=sudo),
            ):
                self.assertEqual(uap.requires_ack_for_local_apply("alice"), expected)
        with patch.object(uap.pwd, "getpwnam", side_effect=KeyError("alice")):
            self.assertTrue(uap.requires_ack_for_local_apply("alice"))

    def test_legacy_sources_migrate_to_password_cidr_key_any(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.legacy_desired_dir.mkdir(parents=True)
            (paths.legacy_desired_dir / "alice.json").write_text(
                json.dumps({
                    "version": 1,
                    "username": "alice",
                    "mode": "sources",
                    "source_lists": ["lan"],
                    "sources": ["10.8.88.10/32"],
                }),
                encoding="utf-8",
            )
            with patch.object(uap.pwd, "getpwnam", return_value=self._user()):
                policy = uap.load_policy("alice", paths)

        self.assertEqual(policy.password.mode, uap.MODE_CIDR)
        self.assertEqual(policy.password.source_lists, ("lan",))
        self.assertEqual(policy.password.sources, ("10.8.88.10/32",))
        self.assertEqual(policy.public_key.mode, uap.MODE_ANY)

    def test_legacy_disabled_migrates_to_password_off_key_any(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.legacy_desired_dir.mkdir(parents=True)
            (paths.legacy_desired_dir / "alice.json").write_text(
                json.dumps({
                    "version": 1,
                    "username": "alice",
                    "mode": "disabled",
                    "source_lists": [],
                    "sources": [],
                }),
                encoding="utf-8",
            )
            with patch.object(uap.pwd, "getpwnam", return_value=self._user()):
                policy = uap.load_policy("alice", paths)

        self.assertEqual(policy.password.mode, uap.MODE_OFF)
        self.assertEqual(policy.public_key.mode, uap.MODE_ANY)

    def test_v2_round_trip_removes_legacy_desired(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.legacy_desired_dir.mkdir(parents=True)
            legacy = paths.legacy_desired_dir / "alice.json"
            legacy.write_text(
                '{"version":1,"username":"alice","mode":"disabled","source_lists":[],"sources":[]}',
                encoding="utf-8",
            )
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(
                    uap.MODE_CIDR,
                    ("lan",),
                    (),
                ),
                public_key=uap.AccessAxisPolicy(
                    uap.MODE_CIDR,
                    ("vpn",),
                    (),
                ),
            )
            with patch.object(uap.pwd, "getpwnam", return_value=self._user()):
                uap.save_policy("alice", policy, paths)
                loaded = uap.load_policy("alice", paths)

            self.assertEqual(loaded, policy)
            self.assertFalse(legacy.exists())
            raw = json.loads(
                (paths.desired_dir / "alice.json").read_text(encoding="utf-8")
            )
            self.assertEqual(raw["version"], 3)
            self.assertEqual(raw["password"]["mode"], "cidr")
            self.assertEqual(raw["public_key"]["mode"], "cidr")
            self.assertFalse(raw["password_totp"])

    def test_v2_policy_loads_with_password_totp_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.desired_dir.mkdir(parents=True)
            (paths.desired_dir / "alice.json").write_text(
                json.dumps({
                    "version": 2,
                    "username": "alice",
                    "password": {
                        "mode": "off",
                        "source_lists": [],
                        "sources": [],
                    },
                    "public_key": {
                        "mode": "any",
                        "source_lists": [],
                        "sources": [],
                    },
                }),
                encoding="utf-8",
            )
            with patch.object(uap.pwd, "getpwnam", return_value=self._user()):
                loaded = uap.load_policy("alice", paths)
        self.assertFalse(loaded.password_totp)
        self.assertEqual(loaded.password.mode, uap.MODE_OFF)
        self.assertEqual(loaded.public_key.mode, uap.MODE_ANY)

    def test_password_totp_any_disables_standalone_password(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_ANY),
            public_key=uap.AccessAxisPolicy(uap.MODE_OFF),
            password_totp=True,
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "totp_user_enabled", return_value=False),
        ):
            rendered = uap.render_sshd(
                "alice",
                policy,
                keyboard_directive="KbdInteractiveAuthentication",
                totp_active=False,
            )
        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("KbdInteractiveAuthentication yes", rendered)
        self.assertIn("PubkeyAuthentication no", rendered)

    def test_password_totp_and_key_can_use_independent_cidrs(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("lan",),
                (),
            ),
            public_key=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("vpn",),
                (),
            ),
            password_totp=True,
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "load_network_lists", return_value=self._network_cfg()),
            patch.object(uap, "totp_user_enabled", return_value=False),
        ):
            rendered = uap.render_sshd(
                "alice",
                policy,
                keyboard_directive="KbdInteractiveAuthentication",
                totp_active=False,
            )
        self.assertIn(
            "Match User alice Address 192.168.10.0/24", rendered
        )
        self.assertIn(
            "Match User alice Address 10.8.88.0/23", rendered
        )
        pwd_block = rendered.split(
            "Match User alice Address 192.168.10.0/24", 1
        )[1].split("Match User alice", 1)[0]
        self.assertIn("KbdInteractiveAuthentication yes", pwd_block)
        self.assertIn("PasswordAuthentication no", pwd_block)
        key_block = rendered.split(
            "Match User alice Address 10.8.88.0/23", 1
        )[1]
        self.assertIn("PubkeyAuthentication yes", key_block)

    def test_password_off_key_cidr_vpn_render(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("vpn",),
                (),
            ),
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "load_network_lists", return_value=self._network_cfg()),
            patch.object(uap, "totp_user_enabled", return_value=False),
        ):
            rendered = uap.render_sshd(
                "alice",
                policy,
                keyboard_directive="ChallengeResponseAuthentication",
                totp_active=False,
            )

        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("ChallengeResponseAuthentication no", rendered)
        self.assertIn(
            "Match User alice Address 10.8.88.0/23",
            rendered,
        )
        key_part = rendered.split(
            "Match User alice Address 10.8.88.0/23",
            1,
        )[1]
        self.assertIn("PubkeyAuthentication yes", key_part)
        self.assertIn("PubkeyAuthentication no", key_part)
        self.assertNotIn("AuthenticationMethods", rendered)

    def test_password_cidr_lan_key_any_render(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("lan",),
                (),
            ),
            public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "load_network_lists", return_value=self._network_cfg()),
            patch.object(uap, "totp_user_enabled", return_value=False),
        ):
            rendered = uap.render_sshd(
                "alice",
                policy,
                keyboard_directive="KbdInteractiveAuthentication",
                totp_active=False,
            )

        self.assertIn(
            "Match User alice Address 192.168.10.0/24",
            rendered,
        )
        self.assertIn("PasswordAuthentication yes", rendered)
        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("PubkeyAuthentication yes", rendered)
        self.assertNotIn("AuthenticationMethods", rendered)

    def test_totp_allows_key_cidr_but_keeps_interactive_owned_by_totp(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("vpn",),
                (),
            ),
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "load_network_lists", return_value=self._network_cfg()),
            patch.object(uap, "totp_user_enabled", return_value=True),
        ):
            rendered = uap.render_sshd(
                "alice",
                policy,
                keyboard_directive="KbdInteractiveAuthentication",
                totp_active=True,
            )

        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("PubkeyAuthentication yes", rendered)
        self.assertNotIn("KbdInteractiveAuthentication", rendered)
        self.assertNotIn("ChallengeResponseAuthentication", rendered)

    def test_totp_rejects_password_any_or_cidr_and_key_off(self):
        candidates = (
            uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_ANY),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            ),
            uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_CIDR, ("lan",), ()),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            ),
            uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_OFF),
            ),
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "load_network_lists", return_value=self._network_cfg()),
            patch.object(uap, "totp_user_enabled", return_value=True),
        ):
            for policy in candidates:
                with self.subTest(policy=policy):
                    with self.assertRaises(uap.UserAccessPolicyError):
                        uap.validate_desired("alice", policy)

    def test_both_methods_explicit_off_is_rejected(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(uap.MODE_OFF),
        )
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "totp_user_enabled", return_value=False),
        ):
            with self.assertRaisesRegex(uap.UserAccessPolicyError, "Suspend"):
                uap.validate_desired("alice", policy)

    def test_cidr_zero_prefix_is_rejected(self):
        axis = uap.AccessAxisPolicy(
            uap.MODE_CIDR,
            (),
            ("0.0.0.0/0",),
        )
        with patch.object(
            uap,
            "load_network_lists",
            return_value=self._network_cfg(),
        ):
            with self.assertRaisesRegex(uap.UserAccessPolicyError, "/0"):
                uap.resolve_axis_sources(axis)

    def test_password_off_apply_requires_authorized_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_main.parent.mkdir(parents=True)
            paths.sshd_main.write_text("Port 22\n", encoding="utf-8")
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )
            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(uap, "authorized_key_count", return_value=0),
            ):
                with self.assertRaisesRegex(
                    uap.UserAccessPolicyError,
                    "authorized SSH key",
                ):
                    uap.apply_policy("alice", policy, paths=paths)

    def test_candidate_uses_legacy_keyboard_directive_capability(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )
            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(
                    uap.sshd_cfg,
                    "detect_keyboard_interactive_directive",
                    return_value="KbdInteractiveAuthentication",
                ) as probe,
            ):
                rendered = uap.candidate_config(
                    "alice",
                    policy,
                    paths=paths,
                    runner=lambda *args, **kwargs: None,
                )

        self.assertIn("KbdInteractiveAuthentication no", rendered)
        self.assertNotIn("ChallengeResponseAuthentication", rendered)
        self.assertTrue(probe.call_args.kwargs["match_scope"])

    def test_validate_independent_password_and_key_cidr_axes(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("lan",),
                (),
            ),
            public_key=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("vpn",),
                (),
            ),
        )

        def effective(username, address, **kwargs):
            client = ip_address(address)
            pwd_ok = client in ip_network("192.168.10.0/24")
            key_ok = client in ip_network("10.8.88.0/23")
            return {
                "passwordauthentication": "yes" if pwd_ok else "no",
                "pubkeyauthentication": "yes" if key_ok else "no",
                "kbdinteractiveauthentication": "no",
                "authenticationmethods": "any",
            }

        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "load_network_lists", return_value=self._network_cfg()),
            patch.object(uap, "totp_user_enabled", return_value=False),
            patch.object(
                uap.sshd_cfg,
                "effective_sshd_values",
                side_effect=effective,
            ),
        ):
            uap.validate_effective("alice", policy)

    def test_password_yes_is_not_effective_when_authenticationmethods_blocks_it(self):
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_ANY),
            public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
        )
        values = {
            "passwordauthentication": "yes",
            "pubkeyauthentication": "yes",
            "kbdinteractiveauthentication": "no",
            "authenticationmethods": "publickey",
        }
        with (
            patch.object(uap.pwd, "getpwnam", return_value=self._user()),
            patch.object(uap, "totp_user_enabled", return_value=False),
            patch.object(
                uap.sshd_cfg,
                "effective_sshd_values",
                return_value=values,
            ),
        ):
            with self.assertRaisesRegex(
                uap.UserAccessPolicyError,
                "AuthenticationMethods",
            ):
                uap.validate_effective("alice", policy)

    @staticmethod
    def _legacy_runner(args, check=False, timeout=20):
        if args and args[0] == "systemctl":
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "-t" in args or "-T" in args:
            cfg = Path(args[args.index("-f") + 1])
            content = cfg.read_text(encoding="utf-8")
            # OpenSSH 7.6: ChallengeResponseAuthentication is global-only;
            # KbdInteractiveAuthentication may be overridden inside Match.
            if "    ChallengeResponseAuthentication " in content:
                return SimpleNamespace(
                    returncode=255, stdout="",
                    stderr="Directive not allowed within a Match block",
                )
            if "-t" in args:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if cfg.name.startswith(".jb-sshd-cap-"):
                disabled = "Match all\n    KbdInteractiveAuthentication no\n" in content
                return SimpleNamespace(
                    returncode=0,
                    stdout=(
                        f"kbdinteractiveauthentication {'no' if disabled else 'yes'}\n"
                        "challengeresponseauthentication yes\n"
                        "passwordauthentication yes\n"
                        "pubkeyauthentication yes\n"
                        "authenticationmethods any\n"
                    ),
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "kbdinteractiveauthentication no\n"
                    "challengeresponseauthentication yes\n"
                    "passwordauthentication no\n"
                    "pubkeyauthentication yes\n"
                    "authenticationmethods any\n"
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_legacy_backend_applies_marked_main_config_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_main.parent.mkdir(parents=True)
            paths.sshd_main.write_text(
                "Port 22\nPasswordAuthentication yes\n",
                encoding="utf-8",
            )
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )
            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(uap, "authorized_key_count", return_value=1),
            ):
                result = uap.apply_policy(
                    "alice",
                    policy,
                    paths=paths,
                    runner=self._legacy_runner,
                )

            self.assertEqual(result.status, "APPLIED")
            self.assertEqual(result.backend, "main")
            rendered = paths.sshd_main.read_text(encoding="utf-8")
            self.assertIn(
                "# BEGIN SysApps managed SSHD: user-access:alice",
                rendered,
            )
            self.assertIn("KbdInteractiveAuthentication no", rendered)
            self.assertNotIn("ChallengeResponseAuthentication no", rendered)
            self.assertFalse(paths.sshd_dir.exists())

    def test_old_sftp_enclosed_ssh_policy_is_pending_until_explicit_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_main.parent.mkdir(parents=True)
            prefix = "Port 22\nPasswordAuthentication yes\n"
            paths.sshd_main.write_text(prefix, encoding="utf-8")
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )
            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(uap, "authorized_key_count", return_value=1),
            ):
                candidate = uap.candidate_config("alice", policy, paths=paths, runner=self._legacy_runner)
                child = (
                    "# BEGIN SysApps managed SSHD: user-access:alice\n"
                    + candidate
                    + "# END SysApps managed SSHD: user-access:alice\n"
                )
                begin = "# BEGIN SYS_APPS SFTP ftp\n"
                end = "# END SYS_APPS SFTP ftp\n"
                sftp = "Match User ftp\n    ForceCommand internal-sftp\n"
                original = prefix + begin + child + sftp + end
                paths.sshd_main.write_text(original, encoding="utf-8")
                self.assertEqual(uap.live_status(
                    "alice", policy, paths=paths, runner=self._legacy_runner,
                ), "pending")
                self.assertEqual(paths.sshd_main.read_text(encoding="utf-8"), original)
                result = uap.apply_policy("alice", policy, paths=paths, runner=self._legacy_runner)
                self.assertEqual(result.status, "APPLIED")
                self.assertEqual(result.backend, "main")
                self.assertEqual(uap.live_status(
                    "alice", policy, paths=paths, runner=self._legacy_runner,
                ), "effective")
                self.assertEqual(uap.apply_policy(
                    "alice", policy, paths=paths, runner=self._legacy_runner,
                ).status, "NO_CHANGE")
            repaired = paths.sshd_main.read_text(encoding="utf-8")
            self.assertIn(child, repaired)
            self.assertIn(begin + sftp + end, repaired)
            self.assertLess(repaired.index(child), repaired.index(begin))
            self.assertFalse(paths.sshd_dir.exists())

    def test_backend_validation_error_is_domain_error_and_restores_main(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_main.parent.mkdir(parents=True)
            original = "Port 22\nPasswordAuthentication yes\n"
            paths.sshd_main.write_text(original, encoding="utf-8")
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )

            def runner(args, check=False, timeout=20):
                if "-t" in args:
                    cfg = Path(args[args.index("-f") + 1])
                    if "BEGIN SysApps managed SSHD" in cfg.read_text(encoding="utf-8"):
                        return SimpleNamespace(
                            returncode=255, stdout="", stderr="Rejected candidate",
                        )
                return self._legacy_runner(args, check=check, timeout=timeout)

            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(uap, "authorized_key_count", return_value=1),
                patch.object(uap, "_reload_sshd") as reload,
            ):
                with self.assertRaisesRegex(uap.UserAccessPolicyError, "Rejected candidate"):
                    uap.apply_policy("alice", policy, paths=paths, runner=runner)
                reload.assert_not_called()
            self.assertEqual(paths.sshd_main.read_text(encoding="utf-8"), original)

    def test_direct_apply_restores_previous_configuration_after_failed_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_main.parent.mkdir(parents=True)
            original = "Port 22\nPasswordAuthentication yes\n"
            paths.sshd_main.write_text(original, encoding="utf-8")
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )
            reloads: list[str] = []

            def reload_config(*, runner):
                reloads.append(paths.sshd_main.read_text(encoding="utf-8"))

            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(uap, "authorized_key_count", return_value=1),
                patch.object(uap, "_reload_sshd", side_effect=reload_config),
                patch.object(uap, "_arm_guarded_rollback") as arm,
                patch.object(
                    uap, "validate_effective",
                    side_effect=uap.UserAccessPolicyError("Verification failed after reload"),
                ),
            ):
                with self.assertRaisesRegex(uap.UserAccessPolicyError, "Verification failed after reload"):
                    uap.apply_policy("alice", policy, paths=paths, runner=self._legacy_runner)
                arm.assert_not_called()
            self.assertEqual(len(reloads), 2)
            self.assertIn("BEGIN SysApps managed SSHD", reloads[0])
            self.assertEqual(reloads[1], original)
            self.assertEqual(paths.sshd_main.read_text(encoding="utf-8"), original)

    def test_dropin_backend_uses_modular_file_and_cleans_legacy_v1(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            paths.sshd_main.parent.mkdir(parents=True)
            paths.sshd_dir.mkdir(parents=True)
            paths.sshd_main.write_text(
                f"Include {paths.sshd_dir}/*.conf\nPort 22\n",
                encoding="utf-8",
            )
            legacy = paths.sshd_dir / "02-jb-sys-apps-user-alice.conf"
            legacy.write_text(
                "Match User alice\n    PasswordAuthentication no\n",
                encoding="utf-8",
            )
            policy = uap.UserAccessPolicy(
                password=uap.AccessAxisPolicy(uap.MODE_OFF),
                public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
            )
            with (
                patch.object(uap.pwd, "getpwnam", return_value=self._user()),
                patch.object(uap, "totp_user_enabled", return_value=False),
                patch.object(uap, "authorized_key_count", return_value=1),
                patch.object(
                    uap.sshd_cfg,
                    "detect_keyboard_interactive_directive",
                    return_value="KbdInteractiveAuthentication",
                ),
            ):
                result = uap.apply_policy(
                    "alice",
                    policy,
                    paths=paths,
                    runner=self._legacy_runner,
                )

            self.assertEqual(result.backend, "dropin")
            self.assertTrue(
                (
                    paths.sshd_dir
                    / "00-jb-sys-apps-user-alice.conf"
                ).is_file()
            )
            self.assertFalse(legacy.exists())
            self.assertNotIn(
                "BEGIN SysApps managed SSHD",
                paths.sshd_main.read_text(encoding="utf-8"),
            )


class UserAccessPolicyMenuTests(unittest.TestCase):
    @staticmethod
    def _screen():
        screen = uap_menu.menu_user_access_policy()
        screen._mData = SimpleNamespace(
            selectedUser=SimpleNamespace(userName="alice")
        )
        return screen

    def test_apply_for_ordinary_account_has_no_prompts_or_ack(self):
        screen = self._screen()
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(uap.MODE_CIDR, sources=("192.0.2.0/24",)),
        )
        with (
            patch.object(screen, "_managed_guard", return_value=None),
            patch.object(uap_menu, "load_policy", return_value=policy),
            patch.object(uap_menu, "validate_desired", return_value=policy),
            patch.object(uap_menu, "requires_ack_for_local_apply", return_value=False),
            patch.object(uap_menu, "get_input") as key_input,
            patch.object(uap_menu, "confirm") as confirm,
            patch.object(uap_menu, "wait_user_access_ack") as wait_ack,
            patch.object(uap_menu, "apply_policy", return_value=uap.ApplyResult("APPLIED", backend="dropin")) as backend,
        ):
            result = screen.apply(None)
        self.assertIsNotNone(result.ok)
        key_input.assert_not_called()
        confirm.assert_not_called()
        wait_ack.assert_not_called()
        backend.assert_called_once_with("alice", policy, acknowledge=None)

    def test_apply_shows_complete_fresh_ssh_command_for_selected_user(self):
        screen = self._screen()
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(uap.MODE_CIDR, sources=("192.0.2.0/24",)),
        )
        transport = SimpleNamespace(ssh_connection="192.0.2.5 41000 203.0.113.20 64623")
        interfaces = [SimpleNamespace(name="tun0", ipv4="10.8.88.1")]

        for value, key_options in (
            (r'"C:\SSH keys\booking"', r" -o IdentitiesOnly=yes -i 'C:\SSH keys\booking'"),
            ("", ""),
        ):
            out = StringIO()
            calls = []

            def enter_identity(*args, **kwargs):
                calls.append("identity")
                return value

            def confirm_policy(message):
                calls.append("confirm")
                return True

            def guarded_apply(username, desired, *, acknowledge):
                calls.append("apply")
                self.assertEqual(username, "alice")
                self.assertEqual(desired, policy)
                self.assertTrue(acknowledge("A1B2C3D4", time() + 90))
                return uap.ApplyResult("APPLIED", backend="dropin")

            with (
                self.subTest(with_identity=bool(value)),
                patch.object(screen, "_managed_guard", return_value=None),
                patch.object(uap_menu, "load_policy", return_value=policy),
                patch.object(uap_menu, "validate_desired", return_value=policy),
                patch.object(uap_menu, "requires_ack_for_local_apply", return_value=True),
                patch.object(uap_menu, "totp_user_enabled", return_value=False),
                patch.object(uap_menu, "get_input", side_effect=enter_identity),
                patch.object(uap_menu, "confirm", side_effect=confirm_policy),
                patch.object(uap_menu, "apply_policy", side_effect=guarded_apply),
                patch.object(ssh_ui, "current_session_info", return_value=transport),
                patch.object(ssh_ui, "is_pending_acknowledged", return_value=True),
                patch("libs.JBLibs.ssh_security.get_ssh_ports", return_value=(64623,)),
                patch("libs.JBLibs.helper.getInterfaces", return_value=interfaces),
                redirect_stdout(out),
            ):
                result = screen.apply(None)
                self.assertIsNotNone(result.ok)
                self.assertEqual(calls, ["identity", "confirm", "apply"])
                lines = out.getvalue().splitlines()
                commands = [line for line in lines if line.startswith("ssh ")]
                prefix = "ssh -t -o ControlMaster=no -o ControlPath=none -o PreferredAuthentications=publickey"
                self.assertEqual(commands, [
                    f'{prefix}{key_options} -p 64623 alice@203.0.113.20 "sudo sys_apps ssh-ack A1B2C3D4"',
                    f'{prefix}{key_options} -p 64623 alice@10.8.88.1 "sudo sys_apps ssh-ack A1B2C3D4"',
                ])
                self.assertIn("sudo sys_apps ssh-ack A1B2C3D4", lines)

    def test_cancel_or_invalid_client_path_leaves_apply_unstarted(self):
        screen = self._screen()
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
        )
        for path, expected in ((None, None), ('unclosed"', uap_menu.TXT_USER_ACCESS_ACK_IDENTITY_INVALID)):
            with (
                self.subTest(path=path),
                patch.object(screen, "_managed_guard", return_value=None),
                patch.object(uap_menu, "load_policy", return_value=policy),
                patch.object(uap_menu, "validate_desired", return_value=policy),
                patch.object(uap_menu, "requires_ack_for_local_apply", return_value=True),
                patch.object(uap_menu, "get_input", return_value=path),
                patch.object(uap_menu, "confirm") as confirm,
                patch.object(uap_menu, "apply_policy") as apply_policy,
            ):
                self.assertEqual(screen.apply(None), expected)
                confirm.assert_not_called()
                apply_policy.assert_not_called()

    def test_apply_skips_client_identity_prompt_for_password_only_policy(self):
        screen = self._screen()
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_ANY),
            public_key=uap.AccessAxisPolicy(uap.MODE_OFF),
        )
        with (
            patch.object(screen, "_managed_guard", return_value=None),
            patch.object(uap_menu, "load_policy", return_value=policy),
            patch.object(uap_menu, "validate_desired", return_value=policy),
            patch.object(uap_menu, "requires_ack_for_local_apply", return_value=True),
            patch.object(uap_menu, "get_input") as key_input,
            patch.object(uap_menu, "confirm", return_value=False) as confirm,
        ):
            self.assertIsNone(screen.apply(None))
            key_input.assert_not_called()
            confirm.assert_called_once()

    def test_parent_rows_show_modes_and_counts_without_addresses(self):
        screen = self._screen()
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                ("lan",),
                (),
            ),
            public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
        )
        networks = network_lists.NetworkLists({
            "lan": tuple(
                f"192.0.2.{idx}/32"
                for idx in range(1, 21)
            ),
            "vpn": ("10.8.88.0/23",),
        })
        with (
            patch.object(uap_menu, "load_policy", return_value=policy),
            patch.object(uap_menu, "load_network_lists", return_value=networks),
            patch.object(uap_menu, "validate_desired", return_value=policy),
            patch.object(uap_menu, "live_status", return_value="effective"),
            patch.object(uap_menu, "backend_status", return_value="dropin"),
            patch.object(uap_menu, "totp_user_enabled", return_value=False),
            patch.object(
                uap_menu,
                "resolve_axis_sources",
                return_value=networks.lists["lan"],
            ),
        ):
            screen.onShowMenu()

        by_choice = {
            item.choice: item
            for item in screen.menu
            if getattr(item, "choice", "")
        }
        self.assertEqual(
            text_remove_terminal_ASCII_ESC(by_choice["pmode"].atRight),
            uap_menu.TXT_USER_ACCESS_MODE_CIDR,
        )
        self.assertEqual(
            text_remove_terminal_ASCII_ESC(by_choice["kmode"].atRight),
            uap_menu.TXT_USER_ACCESS_MODE_ANY,
        )
        self.assertEqual(
            by_choice["prefs"].atRight,
            uap_menu.TXT_ROOT_SELECTED_LIST_COUNT.format(count=1),
        )
        self.assertNotIn("192.0.2.", by_choice["prefs"].atRight)

    def test_preview_uses_real_candidate_generator_with_runtime_defaults(self):
        screen = self._screen()
        policies = (
            (
                uap.UserAccessPolicy(
                    password=uap.AccessAxisPolicy(
                        uap.MODE_CIDR, (), ("192.168.10.0/24",)
                    ),
                    public_key=uap.AccessAxisPolicy(uap.MODE_ANY),
                ),
                "192.168.10.0/24",
                "PasswordAuthentication yes",
            ),
            (
                uap.UserAccessPolicy(
                    password=uap.AccessAxisPolicy(uap.MODE_OFF),
                    public_key=uap.AccessAxisPolicy(
                        uap.MODE_CIDR, (), ("10.8.88.0/23",)
                    ),
                ),
                "10.8.88.0/23",
                "PasswordAuthentication no",
            ),
        )
        for policy, source, password_line in policies:
            for backend, directive in (
                ("dropin", "KbdInteractiveAuthentication"),
                ("main", "KbdInteractiveAuthentication"),
            ):
                with (
                    self.subTest(backend=backend, source=source),
                    patch.object(uap_menu, "load_policy", return_value=policy),
                    patch.object(uap_menu, "backend_status", return_value=backend),
                    patch.object(
                        uap, "load_network_lists",
                        return_value=network_lists.NetworkLists({}),
                    ),
                    patch.object(
                        uap.pwd, "getpwnam",
                        return_value=UserAccessPolicyTests._user(),
                    ),
                    patch.object(uap, "totp_user_enabled", return_value=False),
                    patch.object(
                        uap.sshd_cfg, "detect_keyboard_interactive_directive",
                        return_value=directive,
                    ) as probe,
                    patch.object(uap_menu, "cls"),
                    patch.object(uap_menu, "anyKey") as pause,
                    patch("builtins.print") as output,
                ):
                    screen.preview(None)
                    rendered = "\n".join(
                        str(call.args[0])
                        for call in output.call_args_list if call.args
                    )
                    self.assertIn(
                        "Match User alice Address " + source, rendered
                    )
                    self.assertIn(password_line, rendered)
                    self.assertIn(directive + " no", rendered)
                    self.assertIn("PubkeyAuthentication yes", rendered)
                    self.assertIn(screen._backend_label(backend), rendered)
                    probe.assert_called_once()
                    self.assertIs(probe.call_args.kwargs["runner"], uap._run)
                    self.assertTrue(probe.call_args.kwargs["match_scope"])
                    pause.assert_called_once()

    def test_direct_key_sources_use_shared_ip_editor(self):
        screen = self._screen()
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(
                uap.MODE_CIDR,
                (),
                ("10.8.88.0/23",),
            ),
        )
        replacement = ("10.8.88.0/23", "2001:db8::/64")
        with (
            patch.object(uap_menu, "load_policy", return_value=policy),
            patch.object(
                uap_menu,
                "edit_ip_cidr_list",
                return_value=replacement,
            ) as editor,
            patch.object(uap_menu, "save_policy") as save,
        ):
            result = screen.edit_direct(
                SimpleNamespace(data=uap.AXIS_PUBLIC_KEY)
            )

        self.assertIsNotNone(result)
        editor.assert_called_once_with(
            policy.public_key.sources,
            title=uap_menu.TXT_USER_ACCESS_DIRECT_TITLE.format(
                axis=uap_menu.TXT_USER_ACCESS_PUBLIC_KEY,
                user="alice",
            ),
            allowEmpty=True,
        )
        saved = save.call_args.args[1]
        self.assertEqual(saved.public_key.sources, replacement)
        self.assertEqual(saved.password, policy.password)

    def test_template_sync_keeps_preview_but_locks_access_policy_mutations(self):
        screen = self._screen()
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=4,
            field_locked=lambda field: True,
        )
        policy = uap.UserAccessPolicy(
            password=uap.AccessAxisPolicy(mode=uap.MODE_OFF),
            public_key=uap.AccessAxisPolicy(mode=uap.MODE_ANY),
        )
        with (
            patch.object(uap_menu, "managed_profile_control", return_value=control),
            patch.object(uap_menu, "load_policy", return_value=policy),
            patch.object(uap_menu, "load_network_lists", return_value=SimpleNamespace(lists={})),
            patch.object(uap_menu, "validate_desired"),
            patch.object(uap_menu, "live_status", return_value="effective"),
            patch.object(uap_menu, "backend_status", return_value="dropin"),
            patch.object(uap_menu, "totp_user_enabled", return_value=False),
            patch.object(screen, "_setAppHeader"),
        ):
            screen.onShowMenu()

        by_choice = {
            item.choice: item
            for item in screen.menu
            if item is not None and getattr(item, "choice", None)
        }
        self.assertTrue(by_choice["p"].enabled)
        for choice in ("pmode", "prefs", "pdirect", "kmode", "krefs", "kdirect", "a"):
            self.assertFalse(by_choice[choice].enabled)

    def test_template_sync_access_callback_is_defensively_blocked(self):
        screen = self._screen()
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=4,
            field_locked=lambda field: True,
        )
        with (
            patch.object(uap_menu, "managed_profile_control", return_value=control),
            patch.object(uap_menu, "save_policy") as save,
        ):
            result = screen.set_mode(SimpleNamespace(data=uap.AXIS_PASSWORD))
        self.assertIn("admins", result)
        save.assert_not_called()

    def test_remove_policy_artifacts_works_after_account_is_already_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = uap.UserAccessPolicyPaths(
                desired_dir=root / "desired",
                legacy_desired_dir=root / "legacy-desired",
                sshd_main=root / "sshd_config",
                sshd_dir=root / "sshd_config.d",
                backups=root / "backups",
                pending_ack=root / "pending.json",
            )
            paths.desired_dir.mkdir()
            paths.legacy_desired_dir.mkdir()
            paths.sshd_dir.mkdir()
            (paths.desired_dir / "bg_test.json").write_text("{}", encoding="utf-8")
            (paths.legacy_desired_dir / "bg_test.json").write_text("{}", encoding="utf-8")
            legacy_v1 = paths.sshd_dir / f"{uap.LEGACY_V1_PREFIX}bg_test.conf"
            legacy_90 = paths.sshd_dir / f"{uap.sshMng.SSHD_USER_PREFIX}bg_test.conf"
            legacy_v1.write_text("legacy", encoding="utf-8")
            legacy_90.write_text("legacy", encoding="utf-8")
            mutation = object()

            with (
                patch.object(uap.pwd, "getpwnam", side_effect=AssertionError("passwd lookup forbidden")),
                patch.object(uap.sshd_cfg, "snapshot", side_effect=["v1", "v90"]),
                patch.object(uap.sshd_cfg, "remove_managed_config", return_value=mutation) as remove,
                patch.object(uap.sshd_cfg, "validate_sshd_config"),
                patch.object(uap, "_reload_sshd"),
            ):
                uap.remove_policy_artifacts("bg_test", paths=paths)

            remove.assert_called_once()
            self.assertEqual(remove.call_args.args[:2], (
                "user-access:bg_test",
                f"{uap.MANAGED_PREFIX}bg_test.conf",
            ))
            self.assertFalse((paths.desired_dir / "bg_test.json").exists())
            self.assertFalse((paths.legacy_desired_dir / "bg_test.json").exists())
            self.assertFalse(legacy_v1.exists())
            self.assertFalse(legacy_90.exists())

    def test_remove_policy_artifacts_restores_live_state_on_validation_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = uap.UserAccessPolicyPaths(
                desired_dir=root / "desired",
                legacy_desired_dir=root / "legacy-desired",
                sshd_main=root / "sshd_config",
                sshd_dir=root / "sshd_config.d",
                backups=root / "backups",
                pending_ack=root / "pending.json",
            )
            paths.sshd_dir.mkdir()
            mutation = object()
            with (
                patch.object(uap.sshd_cfg, "snapshot", side_effect=["v1", "v90"]),
                patch.object(uap.sshd_cfg, "remove_managed_config", return_value=mutation),
                patch.object(
                    uap.sshd_cfg,
                    "validate_sshd_config",
                    side_effect=[uap.sshd_cfg.SshdConfigError("bad"), None],
                ),
                patch.object(uap.sshd_cfg, "restore_mutation") as restore_mutation,
                patch.object(uap.sshd_cfg, "restore") as restore,
                patch.object(uap, "_reload_sshd"),
            ):
                with self.assertRaises(uap.UserAccessPolicyError):
                    uap.remove_policy_artifacts("bg_test", paths=paths)
            restore_mutation.assert_called_once_with(mutation)
            self.assertEqual(restore.call_count, 2)


if __name__ == "__main__":
    unittest.main()
