from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.ssh_login_history import SshLoginEvent
from libs.JBLibs.ssh_security import PasswordState

from libs.app.menus.app_30_ssh import menu_user_edit as user_menu
from libs.app.menus.app_30_ssh import menu_user_login_history as history_menu


class UserLoginHistoryMenuTests(unittest.TestCase):
    @staticmethod
    def _data(username: str = "alice"):
        return SimpleNamespace(
            selectedUser=SimpleNamespace(
                userName=username,
            )
        )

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
        access = SimpleNamespace(
            password=SimpleNamespace(mode=user_menu.MODE_OFF),
            public_key=SimpleNamespace(mode=user_menu.MODE_OFF),
        )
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
            patch.object(
                user_menu,
                "load_user_access_policy",
                return_value=access,
            ),
            patch.object(screen, "_setAppHeader"),
        ):
            screen.onShowMenu()

        selected.refresh.assert_called_once_with()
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
            item for item in screen.menu
            if getattr(item, "choice", "") == "groups"
        )
        self.assertIsInstance(group_item.onSelect, user_menu.menu_user_groups)
        self.assertEqual(group_item.data, screen._mData)


if __name__ == "__main__":
    unittest.main()
