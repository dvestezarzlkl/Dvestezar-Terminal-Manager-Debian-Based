from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from time import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.menus.app_30_ssh import menu_admin_security
from libs.app.menus.app_30_ssh import menu_security_wizard as ui
from libs.app.menus.app_30_ssh import security_wizard as plan
from libs.app.menus.app_30_ssh import ssh_menu as ssh_menu_module
from libs.app.menus.app_30_ssh import security_profiles as profiles
from libs.app.menus.app_30_ssh.security_profiles import (
    PROFILE_KEY_ONLY,
    PROFILE_PASSWORD_TOTP,
    PROFILE_PASSWORD_TOTP_OR_KEY,
    PROFILE_KEY_TOTP,
)
from libs.app.menus.app_30_ssh.user_access_policy import (
    MODE_ANY,
    MODE_CIDR,
    MODE_OFF,
    AccessAxisPolicy,
    UserAccessPolicy,
)


class SecurityWizardPlanTests(unittest.TestCase):
    def test_password_totp_profile_disables_key(self):
        current = UserAccessPolicy()
        result = plan.build_user_policy(PROFILE_PASSWORD_TOTP, current)
        self.assertEqual(result.policy.password.mode, MODE_ANY)
        self.assertEqual(result.policy.public_key.mode, MODE_OFF)
        self.assertTrue(result.policy.password_totp)
        self.assertFalse(plan.profile_is_cidr_hardened(result))

    def test_password_totp_preserves_existing_password_cidr(self):
        current = UserAccessPolicy(
            password=AccessAxisPolicy(
                MODE_CIDR,
                ("work",),
                ("192.168.88.10/32",),
            ),
            public_key=AccessAxisPolicy(MODE_ANY),
        )
        result = plan.build_user_policy(PROFILE_PASSWORD_TOTP, current)
        self.assertEqual(result.policy.password.mode, MODE_CIDR)
        self.assertEqual(result.policy.password.source_lists, ("work",))
        self.assertEqual(
            result.policy.password.sources,
            ("192.168.88.10/32",),
        )
        self.assertEqual(result.policy.public_key.mode, MODE_OFF)
        self.assertTrue(result.policy.password_totp)
        self.assertTrue(plan.profile_is_cidr_hardened(result))

    def test_key_only_preserves_existing_key_cidr(self):
        current = UserAccessPolicy(
            password=AccessAxisPolicy(MODE_ANY),
            public_key=AccessAxisPolicy(
                MODE_CIDR,
                ("vpn",),
                ("198.51.100.10/32",),
            ),
            password_totp=True,
        )
        result = plan.build_user_policy(PROFILE_KEY_ONLY, current)
        self.assertEqual(result.policy.password.mode, MODE_OFF)
        self.assertEqual(result.policy.public_key.mode, MODE_CIDR)
        self.assertEqual(result.policy.public_key.source_lists, ("vpn",))
        self.assertFalse(result.policy.password_totp)
        self.assertTrue(plan.profile_is_cidr_hardened(result))

    def test_combined_profile_keeps_password_and_key_cidr_independent(self):
        current = UserAccessPolicy()
        password_axis = AccessAxisPolicy(
            MODE_CIDR,
            ("work",),
            ("192.0.2.10/32",),
        )
        key_axis = AccessAxisPolicy(
            MODE_CIDR,
            ("vpn",),
            ("10.8.88.0/23",),
        )
        result = plan.build_user_policy(
            PROFILE_PASSWORD_TOTP_OR_KEY,
            current,
            password_axis=password_axis,
            key_axis=key_axis,
        )
        self.assertTrue(result.policy.password_totp)
        self.assertEqual(result.policy.password.source_lists, ("work",))
        self.assertEqual(result.policy.public_key.source_lists, ("vpn",))
        self.assertEqual(result.policy.password.sources, ("192.0.2.10/32",))
        self.assertEqual(result.policy.public_key.sources, ("10.8.88.0/23",))
        self.assertTrue(plan.profile_is_cidr_hardened(result))


class SecurityProfileDetectionTests(unittest.TestCase):
    @staticmethod
    def _state(methods: str):
        return SimpleNamespace(
            username="admin",
            authorized_keys=1,
            password=SimpleNamespace(
                has_password=True,
                locked=False,
            ),
            totp=SimpleNamespace(
                package_installed=True,
                pam_module_installed=True,
                pam_sshd_enabled=True,
                user_secret_present=True,
                user_secret_safe=True,
                pam_sshd_required=True,
            ),
            effective_ssh=SimpleNamespace(
                permit_root_login="",
                password_authentication="no",
                pubkey_authentication="yes",
                kbd_interactive_authentication="yes",
                authentication_methods=methods,
                use_pam="yes",
            ),
        )

    def test_key_plus_totp_chain_is_not_misclassified_as_or_profile(self):
        assessment = profiles.assess_profile(
            self._state("publickey,keyboard-interactive:pam"),
            managed_totp_required=True,
            password_cidr=False,
            key_cidr=False,
        )
        self.assertEqual(assessment.profile, PROFILE_KEY_TOTP)
        self.assertTrue(assessment.matches)
        self.assertFalse(assessment.password_totp_path)
        self.assertFalse(assessment.key_path)

    def test_authenticationmethods_any_allows_independent_or_profile(self):
        assessment = profiles.assess_profile(
            self._state("any"),
            managed_totp_required=True,
            password_cidr=False,
            key_cidr=False,
        )
        self.assertEqual(
            assessment.profile,
            PROFILE_PASSWORD_TOTP_OR_KEY,
        )
        self.assertTrue(assessment.password_totp_path)
        self.assertTrue(assessment.key_path)


    def test_cidr_password_totp_is_detected_from_allowed_source(self):
        local = self._state("any")
        local.effective_ssh.pubkey_authentication = "no"
        local.effective_ssh.kbd_interactive_authentication = "no"

        allowed = self._state("any")
        allowed.effective_ssh.pubkey_authentication = "no"
        allowed.effective_ssh.kbd_interactive_authentication = "yes"

        policy = UserAccessPolicy(
            password=AccessAxisPolicy(
                MODE_CIDR,
                (),
                ("192.168.88.10/32",),
            ),
            public_key=AccessAxisPolicy(MODE_OFF),
            password_totp=True,
        )
        with (
            patch.object(
                profiles,
                "source_restrictions",
                return_value=(True, False),
            ),
            patch.object(
                profiles,
                "load_user_policy",
                return_value=policy,
            ),
            patch.object(
                profiles,
                "user_policy_live_status",
                return_value="effective",
            ),
            patch.object(
                profiles,
                "resolve_user_axis_sources",
                return_value=("192.168.88.10/32",),
            ),
            patch.object(
                profiles,
                "sshd_effective",
                return_value=allowed.effective_ssh,
            ) as effective,
        ):
            assessment = profiles.assess_profile(
                local,
                managed_totp_required=True,
            )

        self.assertEqual(assessment.profile, PROFILE_PASSWORD_TOTP)
        self.assertTrue(assessment.matches)
        self.assertTrue(assessment.hardened)
        self.assertTrue(assessment.password_totp_path)
        effective.assert_called_once_with(
            "admin",
            address="192.168.88.10",
        )


class SecurityWizardIdempotenceTests(unittest.TestCase):
    @staticmethod
    def _assessment(profile, *, hardened):
        return SimpleNamespace(
            profile=profile,
            matches=True,
            hardened=hardened,
        )

    def test_ok_plus_selection_exits_without_questions_or_mutation(self):
        current = UserAccessPolicy(
            password=AccessAxisPolicy(MODE_CIDR, ("work",), ()),
            public_key=AccessAxisPolicy(MODE_OFF),
            password_totp=True,
        )
        with (
            patch.object(ui, "load_user_policy", return_value=current),
            patch.object(ui, "_admin_state", return_value=object()),
            patch.object(ui, "managed_user_enabled", return_value=True),
            patch.object(
                ui,
                "assess_profile",
                return_value=self._assessment(
                    PROFILE_PASSWORD_TOTP,
                    hardened=True,
                ),
            ),
            patch.object(ui, "confirm") as ask,
            patch.object(ui, "save_user_policy") as save,
            patch.object(ui, "apply_policy") as apply,
            patch.object(ui, "_prepare_password_totp") as prepare,
        ):
            result = ui._configure_user(
                "alice",
                PROFILE_PASSWORD_TOTP,
            )

        self.assertIsNotNone(result)
        ask.assert_not_called()
        save.assert_not_called()
        apply.assert_not_called()
        prepare.assert_not_called()

    def test_ok_selection_only_offers_cidr_and_no_means_no_mutation(self):
        current = UserAccessPolicy(
            password=AccessAxisPolicy(MODE_ANY),
            public_key=AccessAxisPolicy(MODE_OFF),
            password_totp=True,
        )
        with (
            patch.object(ui, "load_user_policy", return_value=current),
            patch.object(ui, "_admin_state", return_value=object()),
            patch.object(ui, "managed_user_enabled", return_value=True),
            patch.object(
                ui,
                "assess_profile",
                return_value=self._assessment(
                    PROFILE_PASSWORD_TOTP,
                    hardened=False,
                ),
            ),
            patch.object(ui, "confirm", return_value=False) as ask,
            patch.object(ui, "save_user_policy") as save,
            patch.object(ui, "apply_policy") as apply,
            patch.object(ui, "_prepare_password_totp") as prepare,
        ):
            result = ui._configure_user(
                "alice",
                PROFILE_PASSWORD_TOTP,
            )

        self.assertIsNotNone(result)
        ask.assert_called_once()
        save.assert_not_called()
        apply.assert_not_called()
        prepare.assert_not_called()

    def test_unknown_password_state_fails_closed_without_reset(self):
        with (
            patch.object(
                ui,
                "password_state",
                return_value=SimpleNamespace(
                    has_password=None,
                    locked=True,
                ),
            ),
            patch.object(ui, "confirm") as ask,
            patch.object(ui.sshMng, "changeSystemUserPwd") as change,
        ):
            with self.assertRaises(ui.SecurityWizardError):
                ui._set_password_if_missing("alice")

        ask.assert_not_called()
        change.assert_not_called()

    def test_locked_missing_password_does_not_double_lock_after_change(self):
        with (
            patch.object(
                ui,
                "password_state",
                side_effect=[
                    SimpleNamespace(has_password=False, locked=True),
                    SimpleNamespace(has_password=True, locked=True),
                ],
            ),
            patch.object(ui, "confirm", return_value=True),
            patch.object(
                ui.sshMng,
                "changeSystemUserPwd",
                return_value=None,
            ),
            patch.object(ui.sshMng, "lockSystemUserPwd") as lock,
        ):
            ui._set_password_if_missing("alice")

        lock.assert_not_called()

    def test_unlocked_missing_password_is_locked_after_change(self):
        with (
            patch.object(
                ui,
                "password_state",
                side_effect=[
                    SimpleNamespace(has_password=False, locked=False),
                    SimpleNamespace(has_password=True, locked=False),
                ],
            ),
            patch.object(ui, "confirm", return_value=True),
            patch.object(
                ui.sshMng,
                "changeSystemUserPwd",
                return_value=None,
            ),
            patch.object(
                ui.sshMng,
                "lockSystemUserPwd",
                return_value=None,
            ) as lock,
        ):
            ui._set_password_if_missing("alice")

        lock.assert_called_once_with("alice")

    def test_key_only_with_no_unix_password_does_not_call_passwd_lock(self):
        with (
            patch.object(ui, "_ensure_key"),
            patch.object(
                ui,
                "password_state",
                return_value=SimpleNamespace(
                    has_password=False,
                    locked=False,
                ),
            ),
            patch.object(ui.sshMng, "lockSystemUserPwd") as lock,
            patch.object(ui, "key_totp_user_enabled", return_value=False),
            patch.object(ui, "password_user_enabled", return_value=False),
        ):
            ui._prepare_key_only("alice")
        lock.assert_not_called()


class SecurityWizardAckCommandTests(unittest.TestCase):
    def test_shared_ssh_port_label_uses_resolver(self):
        with patch.object(
            ssh_menu_module,
            "get_ssh_ports",
            return_value=(22, 2222),
        ):
            self.assertEqual(ssh_menu_module.ssh_port_label(), "22, 2222")

    def _render_ack(self, username, profile, interfaces):
        out = StringIO()
        with (
            patch("libs.JBLibs.ssh_security.get_ssh_ports", return_value=(22,)),
            patch("libs.JBLibs.helper.getInterfaces", return_value=interfaces),
            patch.object(ssh_menu_module, "current_session_info", return_value=SimpleNamespace(ssh_connection="")),
            patch.object(ssh_menu_module, "is_pending_acknowledged", return_value=True),
            redirect_stdout(out),
        ):
            self.assertTrue(ui._wait_ack(
                username, "53823FD8", time() + 90, profile=profile, path=Path("unused.json"),
            ))
        return out.getvalue()

    def test_password_totp_ack_commands_are_copy_paste_ready(self):
        output = self._render_ack("alice", PROFILE_PASSWORD_TOTP, [
            SimpleNamespace(name="enp0s3", ipv4="192.168.88.11"),
            SimpleNamespace(name="tun0", ipv4="10.8.88.1"),
            SimpleNamespace(name="lo", ipv4="127.0.0.1"),
        ])
        commands = [line for line in output.splitlines() if line.startswith("ssh ")]
        self.assertEqual(len(commands), 2)
        self.assertIn("-p 22 alice@192.168.88.11", commands[0])
        self.assertIn("PreferredAuthentications=keyboard-interactive", commands[0])
        self.assertIn('"sudo sys_apps ssh-ack 53823FD8"', commands[0])
        self.assertIn("alice@10.8.88.1", commands[1])

    def test_combined_profile_prints_both_authentication_paths(self):
        output = self._render_ack("alice", PROFILE_PASSWORD_TOTP_OR_KEY, [
            SimpleNamespace(name="enp0s3", ipv4="192.168.88.11"),
        ])
        commands = [line for line in output.splitlines() if line.startswith("ssh ")]
        self.assertEqual(len(commands), 2)
        self.assertIn("enp0s3 / PWD+TOTP", output)
        self.assertIn("enp0s3 / KEY", output)
        self.assertIn("PreferredAuthentications=keyboard-interactive", commands[0])
        self.assertIn("PreferredAuthentications=publickey", commands[1])

    def test_root_ack_command_does_not_add_sudo(self):
        output = self._render_ack("root", PROFILE_KEY_ONLY, [
            SimpleNamespace(name="enp0s3", ipv4="192.168.88.11"),
        ])
        self.assertIn('-p 22 root@192.168.88.11 "sys_apps ssh-ack 53823FD8"', output)
        self.assertNotIn("sudo sys_apps ssh-ack", output)


class SecurityWizardMenuTests(unittest.TestCase):
    def test_preselected_password_totp_uses_shared_wizard_path(self):
        with patch.object(
            ui,
            "_configure_user",
            return_value="ok",
        ) as configure:
            result = ui.configure_security_profile(
                "alice",
                PROFILE_PASSWORD_TOTP,
            )

        self.assertEqual(result, "ok")
        configure.assert_called_once_with(
            "alice",
            PROFILE_PASSWORD_TOTP,
        )

    def test_admin_security_has_wizard_entry(self):
        screen = menu_admin_security.menu_admin_security()
        with patch.object(
            menu_admin_security,
            "inspect_admin_accounts",
            return_value=(),
        ):
            screen.onShowMenu()

        item = next(
            row
            for row in screen.menu
            if getattr(row, "choice", None) == "wizard"
        )
        self.assertIs(item.onSelect, ui.run_security_wizard)


if __name__ == "__main__":
    unittest.main()
