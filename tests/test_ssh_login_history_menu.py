from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.ssh_login_history import SshLoginEvent
from libs.JBLibs.ssh_security import PasswordState

from libs.app.menus.app_30_ssh import menu_user_edit as user_menu
from libs.app.menus.app_30_ssh import menu_user_login_history as history_menu
from libs.app.menus.app_30_ssh.menu_user_groups import menu_user_groups
from libs.app.managed_user_profile_control import (
    FIELD_AUTHORIZED_KEYS, FIELD_DIALOUT, FIELD_PRIVILEGE,
)


class UserLoginHistoryMenuTests(unittest.TestCase):
    @staticmethod
    def _data(username: str = "alice"):
        return SimpleNamespace(
            selectedUser=SimpleNamespace(
                userName=username,
            )
        )

    def test_key_section_places_actions_first_and_preserves_managed_key_identity(self):
        screen = user_menu.menu_user_edit()
        key = SimpleNamespace(fileName="laptop", included=True)
        user = SimpleNamespace(userName="alice", keys=[key], refresh=Mock())
        screen._mData = SimpleNamespace(selectedUser=user)
        control = SimpleNamespace(field_locked=lambda field: field == FIELD_AUTHORIZED_KEYS)
        with (
            patch.object(screen, "_managed_control", return_value=control),
            patch.object(user_menu, "authorized_key_count", return_value=2),
            patch.object(
                user_menu.ssh_key_bundle, "read_managed_key_pair",
                return_value=(True, (b"public", None), ""),
            ),
        ):
            items = screen._key_items()

        choices = [item for item in items if getattr(item, "choice", "")]
        self.assertEqual([item.choice for item in choices], ["a", "i", "authkeys", "0", "u"])
        self.assertFalse(choices[0].enabled)
        self.assertFalse(choices[1].enabled)
        self.assertTrue(choices[2].enabled)
        self.assertIs(choices[3].data.selectedUser, user)
        self.assertIs(choices[3].data.selectedKey, key)
        self.assertIn("laptop", choices[3].label)

    def test_access_section_keeps_template_and_root_restrictions(self):
        screen = user_menu.menu_user_edit()
        user = SimpleNamespace(userName="alice", isSudoer=True, hasSudoNoPasswd=True)
        screen._mData = SimpleNamespace(selectedUser=user)
        control = SimpleNamespace(
            field_locked=lambda field: field in {FIELD_PRIVILEGE, FIELD_DIALOUT},
        )
        with (
            patch.object(screen, "_managed_control", return_value=control),
            patch.object(screen, "_access_summary", return_value="PWD:OFF KEY:CIDR"),
            patch.object(screen, "checkUserTty", return_value=True),
            patch.object(user_menu.sshMng, "userUsesBash", return_value=True),
            patch.object(user_menu, "password_state", return_value=PasswordState("L", True, True)),
            patch.object(user_menu, "group_summary_or_none", return_value=None),
        ):
            items = {item.choice: item for item in screen._access_items() if getattr(item, "choice", "")}
            self.assertTrue(items["plg"].enabled)
            self.assertTrue(items["groups"].enabled)
            for choice in ("srm", "tty", "spwd"):
                self.assertFalse(items[choice].enabled)

            user.userName = "root"
            root_choices = {item.choice for item in screen._access_items() if getattr(item, "choice", "")}
            self.assertEqual(root_choices, {"totp", "p", "punlock", "groups"})
            self.assertEqual([item.choice for item in screen._account_items()], ["mail"])

    def test_account_section_closes_user_detail_after_profile_change_and_delete(self):
        screen = user_menu.menu_user_edit()
        screen._mData = self._data()
        for transitioned, exists, should_close in (
            (False, True, False), (True, True, True), (False, False, True),
        ):
            with (
                self.subTest(transitioned=transitioned, exists=exists),
                patch.object(user_menu, "userExists", return_value=exists),
            ):
                screen._profile_changed = transitioned
                result = user_menu.onSelReturn()
                screen._after_account(result, None)
                self.assertEqual(bool(result.endMenu), should_close)

    def test_history_menu_renders_normalized_events_only(self):
        screen = history_menu.menu_user_login_history()
        screen._mData = self._data()
        events = (
            SshLoginEvent(
                timestamp=datetime(
                    2026, 12, 10, 12, 41, 4,
                    tzinfo=timezone.utc,
                ),
                username="alice",
                source_ip="192.168.88.10",
                source_port=54321,
                method="keyboard-interactive",
                result="accepted",
                backend="journal",
            ),
            SshLoginEvent(
                timestamp=datetime(
                    2026, 12, 9, 10, 0, 0,
                    tzinfo=timezone.utc,
                ),
                username="alice",
                source_ip="2001:db8::15",
                source_port=2222,
                method="publickey",
                result="accepted",
                backend="auth.log",
            ),
        )
        with (
            patch.object(
                history_menu,
                "get_ssh_login_history",
                return_value=events,
            ) as history,
            patch.object(screen, "_setAppHeader"),
        ):
            screen.onShowMenu()

        history.assert_called_once_with(
            "alice",
            limit=history_menu.LOGIN_HISTORY_LIMIT,
        )
        rows = [
            item
            for item in screen.menu
            if getattr(item, "atRight", "")
        ]
        self.assertEqual(len(rows), 2)
        self.assertFalse(rows[0].enabled)
        self.assertIn("192.168.88.10:54321", rows[0].atRight)
        self.assertIn(
            history_menu.TXT_LOGIN_HISTORY_METHOD_INTERACTIVE,
            rows[0].atRight,
        )
        self.assertIn("[2001:db8::15]:2222", rows[1].atRight)
        self.assertNotIn("journal", rows[0].atRight)
        self.assertNotIn("auth.log", rows[1].atRight)

    def test_history_menu_handles_no_events(self):
        screen = history_menu.menu_user_login_history()
        screen._mData = self._data()
        with (
            patch.object(
                history_menu,
                "get_ssh_login_history",
                return_value=(),
            ),
            patch.object(screen, "_setAppHeader"),
        ):
            screen.onShowMenu()

        self.assertTrue(
            any(
                history_menu.TXT_LOGIN_HISTORY_NONE in item.label
                for item in screen.menu
                if hasattr(item, "label")
            )
        )

    def test_ipv6_source_is_bracketed(self):
        event = SshLoginEvent(
            timestamp=datetime.now(timezone.utc),
            username="alice",
            source_ip="2001:db8::1",
            source_port=22,
            method="publickey",
            result="accepted",
            backend="journal",
        )
        self.assertEqual(
            history_menu.format_login_source(event),
            "[2001:db8::1]:22",
        )

    def test_user_detail_contains_history_submenu(self):
        selected = SimpleNamespace(
            userName="root",
            keyCount=0,
            hasSudo=True,
            keys=[],
            refresh=Mock(),
        )
        screen = user_menu.menu_user_edit()
        screen._mData = SimpleNamespace(selectedUser=selected)
        with (
            patch.object(user_menu, "authorized_key_count", return_value=0),
            patch.object(
                user_menu.user_contact,
                "get_user_email",
                return_value=None,
            ),
            patch.object(
                user_menu.sshMng,
                "getUserShell",
                return_value="/bin/bash",
            ),
            patch.object(
                user_menu.sshMng,
                "userUsesBash",
                return_value=True,
            ),
            patch.object(
                user_menu,
                "password_state",
                return_value=PasswordState("L", True, True),
            ),
            patch.object(screen, "_setAppHeader"),
        ):
            screen.onShowMenu()
            access_item = next(item for item in screen.menu if item.choice == "access")
            access_menu = access_item.onSelect
            access_menu._mData = access_item.data
            with patch.object(access_menu, "_setAppHeader"):
                access_menu.onShowMenu()

        selected.refresh.assert_called_once_with()
        self.assertEqual(
            [item.choice for item in screen.menu if getattr(item, "choice", "")],
            ["keys", "access", "logins", "account", "smb"],
        )
        item = next(
            item
            for item in screen.menu
            if getattr(item, "choice", "") == "logins"
        )
        self.assertIsInstance(
            item.onSelect,
            history_menu.menu_user_login_history,
        )
        self.assertEqual(item.data, screen._mData)
        group_item = next(
            item for item in access_menu.menu
            if getattr(item, "choice", "") == "groups"
        )
        self.assertIsInstance(group_item.onSelect, menu_user_groups)
        self.assertEqual(group_item.data, screen._mData)


if __name__ == "__main__":
    unittest.main()
