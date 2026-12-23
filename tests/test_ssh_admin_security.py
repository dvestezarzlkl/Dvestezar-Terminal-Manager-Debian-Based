from contextlib import redirect_stderr
from io import StringIO
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from libs.app import network_lists
from libs.app.menus.app_30_ssh import security_policy as policy
from libs.app.menus.app_30_ssh import totp_manager as totp
from libs.app.menus.app_30_ssh import headless as ssh_headless
from libs.app.menus.app_30_ssh import hub_provider as ssh_hub
from libs.app.menus.app_30_ssh import menu_user_edit as user_menu
from libs.app.menus.app_30_ssh import menu_user_authorized_keys as auth_keys_menu
from libs.app import menu_network_lists as network_menu
from libs.app.menus.app_30_ssh import menu_root_security as root_menu
from libs.JBLibs.session_ack import SessionInfo, create_pending_ack, is_pending_acknowledged


class HeadlessSshAckTests(unittest.TestCase):
    def test_other_admin_ack_rejects_original_transport_and_direct_root(self):
        origin = "192.0.2.5 41000 203.0.113.20 64623"
        fresh = "192.0.2.5 41001 203.0.113.20 64623"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pending.json"
            token = create_pending_ack(
                path, expires_at=1090.0, rollback_unit="jb-test", expected_user="alice",
                env={"SSH_CONNECTION": origin, "SSH_TTY": "/dev/pts/1"}, now=1000.0,
            )
            with (
                patch.object(ssh_headless, "_PENDING", path),
                patch("libs.JBLibs.session_ack.time.time", return_value=1001.0),
                patch("libs.JBLibs.session_ack.os.geteuid", return_value=0),
                patch("libs.JBLibs.session_ack.pwd.getpwuid", return_value=SimpleNamespace(pw_name="root")),
                redirect_stderr(StringIO()) as errors,
            ):
                with patch.dict("os.environ", {"SSH_CONNECTION": origin, "SSH_TTY": "/dev/pts/1"}, clear=True):
                    self.assertEqual(ssh_headless.main([token]), 1)
                self.assertIn("original SSH transport", errors.getvalue())
                with patch.dict("os.environ", {"SSH_CONNECTION": fresh, "SSH_TTY": "/dev/pts/2"}, clear=True):
                    self.assertEqual(ssh_headless.main([token]), 1)
                self.assertIn("different user", errors.getvalue())
                self.assertFalse(is_pending_acknowledged(token, path=path))

                with patch.dict(
                    "os.environ", {"SSH_CONNECTION": fresh, "SSH_TTY": "/dev/pts/2", "SUDO_USER": "alice"},
                    clear=True,
                ):
                    self.assertEqual(ssh_headless.main([token]), 0)
                self.assertTrue(is_pending_acknowledged(token, path=path))

    def test_sudo_ack_accepts_recovered_fresh_ssh_transport(self):
        with tempfile.TemporaryDirectory() as tmp:
            pending = Path(tmp) / "pending.json"
            origin = {
                "SSH_CONNECTION": "192.168.88.10 41000 192.168.88.11 22",
                "SSH_TTY": "/dev/pts/1",
            }
            with patch(
                "libs.JBLibs.session_ack.secrets.token_hex",
                return_value="425f6910",
            ):
                token = create_pending_ack(
                    pending,
                    expires_at=1090.0,
                    rollback_unit="jb-test",
                    expected_user="dvestezar",
                    env=origin,
                    now=1000.0,
                )

            with (
                patch.object(ssh_headless, "_PENDING", pending),
                patch(
                    "libs.JBLibs.session_ack.time.time",
                    return_value=1001.0,
                ),
                patch(
                    "libs.JBLibs.session_ack.os.geteuid",
                    return_value=0,
                ),
                patch(
                    "libs.JBLibs.session_ack._recover_ssh_session_from_proc",
                    return_value=SessionInfo(
                        ssh_connection=(
                            "192.168.88.10 41001 192.168.88.11 22"
                        ),
                        ssh_tty="/dev/pts/2",
                    ),
                ),
                patch.dict(
                    "libs.JBLibs.session_ack.os.environ",
                    {"SUDO_USER": "dvestezar"},
                    clear=True,
                ),
            ):
                self.assertEqual(ssh_headless.main([token]), 0)


class TotpInitializationTests(unittest.TestCase):
    def test_initialize_uses_sysapps_policy_and_keeps_code_confirmation(self):
        completed = SimpleNamespace(returncode=0)
        safe_state = SimpleNamespace(
            user_secret_present=True,
            user_secret_safe=True,
        )
        with (
            patch.object(
                totp.pwd,
                "getpwnam",
                return_value=SimpleNamespace(),
            ),
            patch.object(totp, "package_installed", return_value=True),
            patch.object(
                totp.subprocess,
                "run",
                return_value=completed,
            ) as run,
            patch.object(totp, "totp_state", return_value=safe_state),
        ):
            totp.initialize_user("alice")

        args = run.call_args.args[0]
        self.assertEqual(
            args,
            [
                "runuser",
                "-u",
                "alice",
                "--",
                "google-authenticator",
                "-t",
                "-d",
                "-f",
                "-r",
                "3",
                "-R",
                "30",
                "-w",
                "3",
            ],
        )
        self.assertNotIn("-C", args)
        self.assertFalse(run.call_args.kwargs["check"])


class NetworkListsTests(unittest.TestCase):
    def test_normalizes_and_resolves_named_lists(self):
        cfg = network_lists.from_dict({
            "version": 1,
            "lists": {
                "work": ["192.0.2.10", "2001:db8::1/128"],
                "vpn": ["10.8.0.0/24"],
            },
        })
        self.assertEqual(
            cfg.resolve(("work", "vpn"), ("198.51.100.2",)),
            ("192.0.2.10/32", "2001:db8::1/128", "10.8.0.0/24", "198.51.100.2/32"),
        )

    def test_unknown_reference_fails_closed(self):
        cfg = network_lists.NetworkLists({"work": ("192.0.2.1/32",)})
        with self.assertRaises(network_lists.NetworkListError):
            cfg.resolve(("missing",), ())


class NetworkListMenuTests(unittest.TestCase):
    def test_top_level_rows_show_count_only(self):
        cfg = network_lists.NetworkLists({
            "work": tuple(f"192.0.2.{idx}/32" for idx in range(1, 21)),
            "vpn": ("10.8.88.0/23",),
        })
        state = SimpleNamespace(
            dirty=False,
            hub_revision=13,
            hub_hash="a" * 64,
            last_error="",
        )
        screen = network_menu.menu_network_lists()
        with (
            patch.object(network_menu, "load_network_lists", return_value=cfg),
            patch.object(network_menu, "load_state", return_value=state),
        ):
            screen.onShowMenu()

        rows = [item for item in screen.menu if getattr(item, "data", None) in {"work", "vpn"}]
        self.assertEqual(len(rows), 2)
        by_name = {item.data: item for item in rows}
        self.assertEqual(by_name["work"].atRight, "20")
        self.assertEqual(by_name["vpn"].atRight, "1")
        self.assertNotIn("192.0.2.", by_name["work"].atRight)

    def test_shared_entry_opens_same_menu_with_compact_count(self):
        cfg = network_lists.NetworkLists({"work": ("192.0.2.10/32",)})
        with patch.object(network_menu, "load_network_lists", return_value=cfg):
            for choice in ("lists", "custom"):
                item = network_menu.network_lists_menu_item(choice)
                self.assertEqual(item.choice, choice)
                self.assertEqual(item.atRight, "1")
                self.assertIsInstance(item.onSelect, network_menu.menu_network_lists)
        with patch.object(network_menu, "load_network_lists", side_effect=network_lists.NetworkListError("invalid")):
            item = network_menu.network_lists_menu_item()
            self.assertEqual(item.atRight, network_menu.TXT_NETLIST_STATUS_ERROR)
            self.assertIsInstance(item.onSelect, network_menu.menu_network_lists)

    def test_edit_list_uses_shared_ip_cidr_editor_and_saves_result(self):
        cfg = network_lists.NetworkLists({"work": ("192.0.2.10/32",)})
        screen = network_menu.menu_network_lists()
        selected = SimpleNamespace(data="work")
        replacement = ("192.0.2.10/32", "198.51.100.0/24")
        with (
            patch.object(network_menu, "load_network_lists", return_value=cfg),
            patch.object(
                network_menu,
                "edit_ip_cidr_list",
                return_value=replacement,
            ) as editor,
            patch.object(network_menu, "save_network_lists") as save,
            patch.object(screen, "_saved_and_sync", return_value="saved"),
        ):
            result = screen.edit_list(selected)

        self.assertEqual(result, "saved")
        editor.assert_called_once_with(
            cfg.lists["work"],
            title=network_menu.TXT_NETLIST_EDITOR_TITLE.format(name="work"),
            allowEmpty=False,
        )
        saved_cfg = save.call_args.args[0]
        self.assertEqual(saved_cfg.lists["work"], replacement)


class RootPolicyMenuTests(unittest.TestCase):
    def setUp(self):
        self.networks = network_lists.NetworkLists({
            "work": tuple(f"192.0.2.{idx}/32" for idx in range(1, 21)),
            "vpn": ("10.8.88.0/23",),
        })
        self.policy = policy.RootSshPolicy(
            enabled=True,
            source_lists=("work",),
            sources=("198.51.100.10/32", "203.0.113.10/32"),
        )

    def test_root_menu_shows_compact_counts(self):
        screen = root_menu.menu_root_security()
        resolved = self.networks.resolve(
            self.policy.source_lists,
            self.policy.sources,
        )
        with (
            patch.object(root_menu, "load_policy", return_value=self.policy),
            patch.object(root_menu, "load_network_lists", return_value=self.networks),
            patch.object(root_menu, "resolve_sources", return_value=resolved),
            patch.object(root_menu, "preflight", return_value=("dvestezar",)),
            patch.object(screen, "_live_status", return_value="OK"),
        ):
            screen.onShowMenu()

        by_choice = {
            item.choice: item
            for item in screen.menu
            if getattr(item, "choice", "")
        }
        self.assertEqual(
            by_choice["lists"].atRight,
            root_menu.TXT_ROOT_AVAILABLE_LIST_COUNT.format(count=2),
        )
        self.assertEqual(
            by_choice["refs"].atRight,
            root_menu.TXT_ROOT_SELECTED_LIST_COUNT.format(count=1),
        )
        self.assertEqual(
            by_choice["direct"].atRight,
            root_menu.TXT_ROOT_CIDR_COUNT.format(count=2),
        )
        self.assertNotIn("192.0.2.", by_choice["refs"].atRight)
        self.assertTrue(by_choice["a"].enabled)
        self.assertEqual(by_choice["a"].atRight, root_menu.TXT_ROOT_APPLY_READY)

    def test_root_menu_disables_apply_when_preflight_is_blocked(self):
        screen = root_menu.menu_root_security()
        resolved = self.networks.resolve(
            self.policy.source_lists,
            self.policy.sources,
        )
        blocked = "No non-root SSH-key administrator with sudo was found."
        with (
            patch.object(root_menu, "load_policy", return_value=self.policy),
            patch.object(root_menu, "load_network_lists", return_value=self.networks),
            patch.object(root_menu, "resolve_sources", return_value=resolved),
            patch.object(
                root_menu,
                "preflight",
                side_effect=root_menu.RootSshPolicyError(blocked),
            ),
            patch.object(screen, "_live_status", return_value="OK"),
        ):
            screen.onShowMenu()

        apply_item = next(
            item
            for item in screen.menu
            if getattr(item, "choice", "") == "a"
        )
        self.assertFalse(apply_item.enabled)
        self.assertEqual(
            apply_item.atRight,
            root_menu.TXT_ROOT_APPLY_BLOCKED.format(reason=blocked),
        )

    def test_root_apply_preflight_blocks_before_confirmation(self):
        screen = root_menu.menu_root_security()
        blocked = "No non-root SSH-key administrator with sudo was found."
        with (
            patch.object(root_menu, "load_policy", return_value=self.policy),
            patch.object(root_menu, "resolve_sources"),
            patch.object(
                root_menu,
                "preflight",
                side_effect=root_menu.RootSshPolicyError(blocked),
            ),
            patch.object(root_menu, "confirm") as ask,
        ):
            result = screen.apply(SimpleNamespace())

        self.assertEqual(result, blocked)
        ask.assert_not_called()

    def test_direct_sources_use_shared_ip_cidr_editor(self):
        screen = root_menu.menu_root_security()
        replacement = ("198.51.100.10/32", "2001:db8::1/128")
        with (
            patch.object(root_menu, "load_policy", return_value=self.policy),
            patch.object(
                root_menu,
                "edit_ip_cidr_list",
                return_value=replacement,
            ) as editor,
            patch.object(root_menu, "resolve_sources"),
            patch.object(root_menu, "save_policy") as save,
        ):
            result = screen.edit_direct(SimpleNamespace())

        self.assertIsNotNone(result)
        editor.assert_called_once_with(
            self.policy.sources,
            title=root_menu.TXT_ROOT_EDIT_DIRECT,
            allowEmpty=True,
        )
        saved = save.call_args.args[0]
        self.assertEqual(saved.sources, replacement)
        self.assertEqual(saved.source_lists, self.policy.source_lists)

    def test_named_list_refs_use_select_toggle_and_save(self):
        screen = root_menu.menu_root_security()
        toggle_vpn = SimpleNamespace(
            item=root_menu.select_item(
                "vpn",
                data=("toggle", "vpn"),
            )
        )
        save_choice = SimpleNamespace(
            item=root_menu.select_item(
                "save",
                data=("save", None),
            )
        )
        with (
            patch.object(root_menu, "load_policy", return_value=self.policy),
            patch.object(root_menu, "load_network_lists", return_value=self.networks),
            patch.object(
                root_menu,
                "select",
                side_effect=[toggle_vpn, save_choice],
            ),
            patch.object(root_menu, "resolve_sources"),
            patch.object(root_menu, "save_policy") as save,
        ):
            result = screen.edit_refs(SimpleNamespace())

        self.assertIsNotNone(result)
        saved = save.call_args.args[0]
        self.assertEqual(saved.source_lists, ("vpn", "work"))
        self.assertEqual(saved.sources, self.policy.sources)


class RootPolicyTests(unittest.TestCase):
    def setUp(self):
        self.networks = network_lists.NetworkLists({
            "work": ("192.0.2.10/32",),
            "vpn": ("10.8.0.0/24",),
        })
        self.root_policy = policy.RootSshPolicy(
            enabled=True, source_lists=("work", "vpn"), sources=()
        )

    def _runner(self, args, check=False, timeout=20):
        if args[:3] == ["sshd", "-T", "-C"]:
            addr = args[3].split("addr=", 1)[1]
            allowed = addr.startswith("10.8.0.") or addr == "192.0.2.10"
            permit = "prohibit-password" if allowed else "no"
            stdout = "\n".join([
                f"permitrootlogin {permit}",
                "pubkeyauthentication yes",
                "passwordauthentication no",
                "kbdinteractiveauthentication no",
                "authenticationmethods publickey",
            ])
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_render_has_allowlist_before_root_deny(self):
        with patch.object(policy, "load_network_lists", return_value=self.networks):
            content = policy.render_root_sshd(self.root_policy)
        self.assertLess(
            content.index("Match User root Address"),
            content.index("\nMatch User root\n"),
        )
        self.assertIn("PermitRootLogin prohibit-password", content)
        self.assertIn("AuthenticationMethods publickey", content)
        self.assertIn("PermitRootLogin no", content)

    def test_preflight_requires_current_client_inside_allowlist(self):
        with (
            patch.object(policy, "load_network_lists", return_value=self.networks),
            patch.object(policy, "authorized_key_count", return_value=1),
            patch.object(policy, "fallback_admins", return_value=("dvestezar",)),
        ):
            with self.assertRaisesRegex(policy.RootSshPolicyError, "Current SSH client"):
                policy.preflight(
                    self.root_policy,
                    env={"SSH_CONNECTION": "203.0.113.5 40000 10.0.0.2 22"},
                )

    def test_validate_effective_checks_allowed_and_denied(self):
        with patch.object(policy, "load_network_lists", return_value=self.networks):
            policy.validate_effective(self.root_policy, runner=self._runner)

    def test_guarded_apply_writes_candidate_and_requires_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = policy.SshSecurityPaths(
                config=root / "etc" / "ssh_security.json",
                managed_sshd=root / "etc" / "ssh" / "sshd_config.d" / "00-jb.conf",
                backups=root / "backups",
                pending_ack=root / "run" / "pending.json",
            )
            acknowledgements = []
            def acknowledge(token, expires):
                acknowledgements.append((token, expires))
                return True
            with (
                patch.object(policy, "load_network_lists", return_value=self.networks),
                patch.object(policy, "authorized_key_count", return_value=1),
                patch.object(policy, "fallback_admins", return_value=("dvestezar",)),
            ):
                result = policy.apply_root_policy(
                    self.root_policy,
                    acknowledge=acknowledge,
                    paths=paths,
                    runner=self._runner,
                    env={"SSH_CONNECTION": "10.8.0.5 41000 10.0.0.2 22"},
                )
            self.assertEqual(result.status, "APPLIED")
            self.assertEqual(len(acknowledgements), 1)
            self.assertTrue(paths.managed_sshd.is_file())
            self.assertIn("Match User root Address", paths.managed_sshd.read_text())
            self.assertFalse(paths.pending_ack.exists())

    def test_guarded_apply_rolls_back_when_ack_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = policy.SshSecurityPaths(
                config=root / "etc" / "ssh_security.json",
                managed_sshd=root / "etc" / "ssh" / "sshd_config.d" / "00-jb.conf",
                backups=root / "backups",
                pending_ack=root / "run" / "pending.json",
            )
            paths.managed_sshd.parent.mkdir(parents=True)
            paths.managed_sshd.write_text("# previous\n", encoding="utf-8")
            with (
                patch.object(policy, "load_network_lists", return_value=self.networks),
                patch.object(policy, "authorized_key_count", return_value=1),
                patch.object(policy, "fallback_admins", return_value=("dvestezar",)),
            ):
                result = policy.apply_root_policy(
                    self.root_policy,
                    acknowledge=lambda token, expires: False,
                    paths=paths,
                    runner=self._runner,
                    env={"SSH_CONNECTION": "10.8.0.5 41000 10.0.0.2 22"},
                )
            self.assertEqual(result.status, "ROLLED_BACK")
            self.assertEqual(paths.managed_sshd.read_text(encoding="utf-8"), "# previous\n")


class TotpManagerTests(unittest.TestCase):
    def test_pam_branch_preserves_common_auth_for_non_totp_users(self):
        original = "# PAM SSH\n@include common-auth\naccount required pam_nologin.so\n"
        rendered = totp.render_pam(original)
        self.assertIn(
            "auth [success=1 default=ignore] pam_succeed_if.so user ingroup jb-ssh-totp",
            rendered,
        )
        self.assertIn("auth substack common-auth", rendered)
        self.assertIn(
            "auth [success=1 default=ignore] pam_succeed_if.so user notingroup jb-ssh-totp",
            rendered,
        )
        self.assertEqual(
            rendered.count("auth required pam_google_authenticator.so"),
            2,
        )
        self.assertIn(
            "user notingroup jb-ssh-pwd-totp",
            rendered,
        )
        self.assertNotIn("@include common-auth", rendered)
        self.assertIn("account required pam_nologin.so", rendered)

    def test_pam_render_is_idempotent(self):
        original = "@include common-auth\n"
        once = totp.render_pam(original)
        twice = totp.render_pam(once)
        self.assertEqual(once, twice)

    def test_managed_conditional_google_is_not_legacy_global_totp(self):
        with tempfile.TemporaryDirectory() as tmp:
            pam_dir = Path(tmp)
            sshd = pam_dir / "sshd"
            common = pam_dir / "common-auth"
            common.write_text(
                "auth required pam_unix.so\n",
                encoding="utf-8",
            )
            sshd.write_text(
                totp.render_pam("@include common-auth\n"),
                encoding="utf-8",
            )
            self.assertFalse(
                totp.legacy_password_totp_required(sshd)
            )

    def test_legacy_google_in_common_auth_is_found_through_managed_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            pam_dir = Path(tmp)
            sshd = pam_dir / "sshd"
            common = pam_dir / "common-auth"
            common.write_text(
                "auth required pam_unix.so\n"
                "auth required pam_google_authenticator.so\n",
                encoding="utf-8",
            )
            sshd.write_text(
                totp.render_pam("@include common-auth\n"),
                encoding="utf-8",
            )
            self.assertTrue(
                totp.legacy_password_totp_required(sshd)
            )

    def test_sshd_group_requires_key_then_keyboard_interactive_pam(self):
        rendered = totp.render_sshd_group()
        self.assertIn("Match Group jb-ssh-totp", rendered)
        self.assertIn("PasswordAuthentication no", rendered)
        self.assertIn("KbdInteractiveAuthentication yes", rendered)
        self.assertIn(
            "AuthenticationMethods publickey,keyboard-interactive:pam",
            rendered,
        )

    @staticmethod
    def _runner(args, check=False, timeout=30):
        if args[:3] == ["sshd", "-T", "-C"]:
            return SimpleNamespace(
                returncode=0,
                stdout="\n".join([
                    "usepam yes",
                    "pubkeyauthentication yes",
                    "passwordauthentication no",
                    "kbdinteractiveauthentication yes",
                    "authenticationmethods publickey,keyboard-interactive:pam",
                ]),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def _paths(self, root: Path) -> totp.TotpPaths:
        pam = root / "etc" / "pam.d" / "sshd"
        pam.parent.mkdir(parents=True)
        pam.write_text("@include common-auth\n", encoding="utf-8")
        return totp.TotpPaths(
            pam_sshd=pam,
            sshd_group=root / "etc" / "ssh" / "sshd_config.d" / "01-jb.conf",
            backups=root / "backups",
            pending_ack=root / "run" / "pending.json",
        )

    def _patches(self, username="dvestezar"):
        user = SimpleNamespace(pw_name=username, pw_uid=1000, pw_gid=1000)
        sudo = SimpleNamespace(gr_mem=[username], gr_gid=27)
        state = SimpleNamespace(
            package_installed=True,
            pam_module_installed=True,
            user_secret_present=True,
            user_secret_safe=True,
        )
        return (
            patch.object(totp.pwd, "getpwnam", return_value=user),
            patch.object(totp.grp, "getgrnam", return_value=sudo),
            patch.object(totp, "totp_state", return_value=state),
            patch.object(totp, "authorized_key_count", return_value=1),
            patch.object(totp, "_module_exists", return_value=True),
            patch.object(totp, "user_enabled", return_value=False),
            patch.object(totp, "password_user_enabled", return_value=False),
            patch.object(totp, "_ensure_group", return_value=True),
        )

    def test_guarded_totp_enable_requires_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            acks = []
            patches = self._patches()
            with (
                patches[0], patches[1], patches[2], patches[3],
                patches[4], patches[5], patches[6], patches[7],
            ):
                result = totp.enable_user(
                    "dvestezar",
                    acknowledge=lambda token, expires: acks.append((token, expires)) or True,
                    paths=paths,
                    runner=self._runner,
                    env={"SSH_CONNECTION": "10.8.0.5 41000 10.0.0.2 22"},
                )
            self.assertEqual(result.status, "APPLIED")
            self.assertEqual(len(acks), 1)
            self.assertIn(
                "pam_google_authenticator.so",
                paths.pam_sshd.read_text(encoding="utf-8"),
            )
            self.assertIn(
                "AuthenticationMethods publickey,keyboard-interactive:pam",
                paths.sshd_group.read_text(encoding="utf-8"),
            )
            self.assertFalse(paths.pending_ack.exists())

    def test_guarded_totp_enable_rolls_back_without_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            original = paths.pam_sshd.read_text(encoding="utf-8")
            patches = self._patches()
            with (
                patches[0], patches[1], patches[2], patches[3],
                patches[4], patches[5], patches[6], patches[7],
                patch.object(totp, "_remove_group_member") as remove_member,
            ):
                result = totp.enable_user(
                    "dvestezar",
                    acknowledge=lambda token, expires: False,
                    paths=paths,
                    runner=self._runner,
                    env={"SSH_CONNECTION": "10.8.0.5 41000 10.0.0.2 22"},
                )
            self.assertEqual(result.status, "ROLLED_BACK")
            self.assertEqual(paths.pam_sshd.read_text(encoding="utf-8"), original)
            self.assertFalse(paths.sshd_group.exists())
            remove_member.assert_called_once_with("dvestezar", runner=self._runner)

    def test_prepare_password_totp_requires_live_password_and_writes_pam_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            user = SimpleNamespace(
                pw_name="dvestezar",
                pw_uid=1000,
                pw_gid=1000,
            )
            sudo = SimpleNamespace(gr_mem=["dvestezar"], gr_gid=27)
            state = SimpleNamespace(
                package_installed=True,
                pam_module_installed=True,
                user_secret_present=True,
                user_secret_safe=True,
            )
            pwd_state = SimpleNamespace(
                has_password=True,
                locked=True,
            )
            calls = []

            def runner(args, check=False, timeout=30):
                calls.append(tuple(args))
                return SimpleNamespace(
                    returncode=0,
                    stdout="",
                    stderr="",
                )

            with (
                patch.object(totp.pwd, "getpwnam", return_value=user),
                patch.object(totp.grp, "getgrnam", return_value=sudo),
                patch.object(totp, "totp_state", return_value=state),
                patch.object(totp, "password_state", return_value=pwd_state),
                patch.object(totp, "user_enabled", return_value=False),
                patch.object(totp, "password_user_enabled", return_value=False),
                patch.object(totp, "_module_exists", return_value=True),
                patch.object(totp, "_ensure_group", return_value=True) as ensure,
            ):
                result = totp.prepare_password_user(
                    "dvestezar",
                    paths=paths,
                    runner=runner,
                )

            self.assertEqual(result.status, "APPLIED")
            ensure.assert_called_once_with(
                "dvestezar",
                runner=runner,
                group_name=totp.PASSWORD_TOTP_GROUP,
            )
            self.assertIn(
                "user notingroup jb-ssh-pwd-totp",
                paths.pam_sshd.read_text(encoding="utf-8"),
            )
            self.assertFalse(any(
                args[:3] == ("sshd", "-T", "-C")
                for args in calls
            ))

    def test_prepare_password_totp_rejects_key_totp_membership(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            user = SimpleNamespace(
                pw_name="dvestezar",
                pw_uid=1000,
                pw_gid=1000,
            )
            state = SimpleNamespace(
                package_installed=True,
                pam_module_installed=True,
                user_secret_present=True,
                user_secret_safe=True,
            )
            with (
                patch.object(totp.pwd, "getpwnam", return_value=user),
                patch.object(totp, "totp_state", return_value=state),
                patch.object(totp, "user_enabled", return_value=True),
            ):
                with self.assertRaisesRegex(totp.TotpManagerError, "Key\+TOTP"):
                    totp.prepare_password_user(
                        "dvestezar",
                        paths=paths,
                        runner=self._runner,
                    )

    def test_rollback_preserves_preexisting_totp_membership(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = self._paths(Path(tmp))
            backup = Path(tmp) / "backup"
            backup.mkdir()
            (backup / "pam-sshd").write_text("@include common-auth\n", encoding="utf-8")
            with patch.object(totp, "_remove_group_member") as remove_member:
                totp._restore(
                    "dvestezar",
                    paths,
                    backup,
                    False,
                    True,
                    runner=self._runner,
                )
            remove_member.assert_not_called()


class SshSecurityHubTests(unittest.TestCase):
    def test_health_is_critical_without_root_key(self):
        root = SimpleNamespace(username="root", authorized_keys=0)
        with patch.object(ssh_hub, "inspect_admin_accounts", return_value=(root,)):
            self.assertEqual(ssh_hub.inspect_ssh_security_health(), "critical")

    def test_health_is_warning_until_root_policy_is_enabled(self):
        root = SimpleNamespace(username="root", authorized_keys=1)
        desired = SimpleNamespace(enabled=False)
        with (
            patch.object(ssh_hub, "inspect_admin_accounts", return_value=(root,)),
            patch.object(ssh_hub, "fallback_admins", return_value=("dvestezar",)),
            patch.object(ssh_hub, "load_policy", return_value=desired),
        ):
            self.assertEqual(ssh_hub.inspect_ssh_security_health(), "warning")

    def test_health_is_ok_only_after_effective_validation(self):
        root = SimpleNamespace(username="root", authorized_keys=1)
        desired = SimpleNamespace(enabled=True)
        with (
            patch.object(ssh_hub, "inspect_admin_accounts", return_value=(root,)),
            patch.object(ssh_hub, "fallback_admins", return_value=("dvestezar",)),
            patch.object(ssh_hub, "load_policy", return_value=desired),
            patch.object(ssh_hub, "validate_effective") as validate,
        ):
            self.assertEqual(ssh_hub.inspect_ssh_security_health(), "ok")
            validate.assert_called_once_with(desired)


class AuthorizedKeysMenuTests(unittest.TestCase):
    @staticmethod
    def _entry(line_no=1, comment="root@example"):
        return auth_keys_menu.AuthorizedKeyEntry(
            line_no=line_no,
            key_type="ssh-ed25519",
            fingerprint="SHA256:testfingerprint",
            comment=comment,
            options="",
            line=f"ssh-ed25519 AAAA {comment}",
            valid=True,
        )

    def test_menu_lists_effective_authorized_keys(self):
        screen = auth_keys_menu.menu_user_authorized_keys()
        screen._mData = SimpleNamespace(
            selectedUser=SimpleNamespace(userName="root")
        )
        entries = (
            self._entry(1, "first"),
            self._entry(3, "second"),
        )
        with patch.object(
            auth_keys_menu,
            "list_authorized_keys",
            return_value=entries,
        ):
            screen.onShowMenu()

        rows = [
            item for item in screen.menu
            if getattr(item, "choice", None) in {"0", "1"}
        ]
        self.assertEqual(len(rows), 2)
        self.assertIn("first", rows[0].label)
        self.assertEqual(rows[0].atRight, "SHA256:testfingerprint")

    def test_detail_shows_full_public_line_without_mutation(self):
        screen = auth_keys_menu.menu_user_authorized_keys()
        entry = self._entry()
        selected = SimpleNamespace(data=entry)
        with (
            patch.object(auth_keys_menu, "cls"),
            patch.object(auth_keys_menu, "anyKey"),
            patch("builtins.print") as printer,
        ):
            result = screen.showEntry(selected)
        self.assertIsNone(result)
        printer.assert_any_call(entry.line)


class UserPasswordLockMenuTests(unittest.TestCase):
    @staticmethod
    def _screen():
        screen = user_menu.menu_user_edit()
        screen._mData = SimpleNamespace(
            selectedUser=SimpleNamespace(
                userName="alice",
            )
        )
        return screen

    def test_lock_refuses_user_without_enabled_ssh_key(self):
        screen = self._screen()
        with (
            patch.object(user_menu, "authorized_key_count", return_value=0),
            patch.object(user_menu.sshMng, "lockSystemUserPwd") as lock,
        ):
            result = screen.lockUserPassword(None)
        self.assertIsInstance(result, str)
        lock.assert_not_called()

    def test_lock_calls_shared_jblibs_helper(self):
        screen = self._screen()
        with (
            patch.object(user_menu, "authorized_key_count", return_value=1),
            patch.object(user_menu, "confirm", return_value=True),
            patch.object(user_menu.sshMng, "lockSystemUserPwd", return_value=None) as lock,
        ):
            screen.lockUserPassword(None)
        lock.assert_called_once_with("alice")

    def test_root_lock_requires_non_root_key_sudo_fallback(self):
        screen = self._screen()
        screen._mData.selectedUser.userName = "root"
        with (
            patch.object(user_menu, "authorized_key_count", return_value=1),
            patch(
                "libs.app.menus.app_30_ssh.security_policy.fallback_admins",
                return_value=(),
            ),
            patch.object(user_menu, "confirm") as ask,
            patch.object(user_menu.sshMng, "lockSystemUserPwd") as lock,
        ):
            result = screen.lockUserPassword(None)
        self.assertIsInstance(result, str)
        ask.assert_not_called()
        lock.assert_not_called()

    def test_import_public_key_uses_existing_jblibs_importer(self):
        screen = self._screen()
        with patch.object(
            user_menu.sshMng,
            "import_certificate",
            return_value=None,
        ) as importer:
            result = screen.importPublicKey(None)
        self.assertIsNone(result)
        importer.assert_called_once_with("alice")

    def test_unlock_calls_shared_jblibs_helper(self):
        screen = self._screen()
        with (
            patch.object(user_menu, "confirm", return_value=True),
            patch.object(user_menu.sshMng, "unlockSystemUserPwd", return_value=None) as unlock,
        ):
            screen.unlockUserPassword(None)
        unlock.assert_called_once_with("alice")

    def test_template_sync_blocks_managed_password_lock_but_not_password_secret(self):
        screen = self._screen()
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=4,
            field_locked=lambda field: field == user_menu.FIELD_PASSWORD_STATE,
        )
        with (
            patch.object(user_menu, "managed_profile_control", return_value=control),
            patch.object(user_menu.sshMng, "lockSystemUserPwd") as lock,
        ):
            result = screen.lockUserPassword(None)
        self.assertIn("admins", result)
        lock.assert_not_called()

    def test_template_sync_blocks_public_key_import(self):
        screen = self._screen()
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=4,
            field_locked=lambda field: field == user_menu.FIELD_AUTHORIZED_KEYS,
        )
        with (
            patch.object(user_menu, "managed_profile_control", return_value=control),
            patch.object(user_menu.sshMng, "import_certificate") as importer,
        ):
            result = screen.importPublicKey(None)
        self.assertIn("admins", result)
        importer.assert_not_called()


class ManagedTotpPolicyMenuTests(unittest.TestCase):
    @staticmethod
    def _screen():
        from libs.app.menus.app_30_ssh import menu_user_totp as totp_menu
        screen = totp_menu.menu_user_totp()
        screen._mData = SimpleNamespace(
            selectedUser=SimpleNamespace(userName="alice", isSudoer=True)
        )
        return screen, totp_menu

    def test_sync_blocks_totp_policy_callback_but_not_local_secret_initializer(self):
        screen, totp_menu = self._screen()
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=5,
            field_locked=lambda field: True,
        )
        with (
            patch.object(totp_menu, "managed_profile_control", return_value=control),
            patch.object(totp_menu, "configure_security_profile") as configure,
        ):
            result = screen.enable_password(None)
        self.assertIn("admins", result)
        configure.assert_not_called()

    def test_sync_menu_keeps_install_and_initialize_local(self):
        screen, totp_menu = self._screen()
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=5,
            field_locked=lambda field: True,
        )
        state = SimpleNamespace(
            package_installed=False,
            pam_module_installed=False,
            pam_sshd_enabled=False,
            user_secret_present=False,
            user_secret_safe=False,
        )
        with (
            patch.object(totp_menu, "managed_profile_control", return_value=control),
            patch.object(totp_menu, "totp_state", return_value=state),
            patch.object(totp_menu, "user_enabled", return_value=False),
            patch.object(totp_menu, "password_user_enabled", return_value=False),
            patch.object(screen, "_setAppHeader"),
        ):
            screen.onShowMenu()
        by_choice = {
            item.choice: item
            for item in screen.menu
            if item is not None and getattr(item, "choice", None)
        }
        self.assertTrue(by_choice["install"].enabled)



if __name__ == "__main__":
    unittest.main()
