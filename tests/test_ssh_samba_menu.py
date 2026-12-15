from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.menus.app_30_ssh import menu_user_samba as ui
from libs.app import remove_instance


class SambaUserMenuTests(unittest.TestCase):
    def setUp(self):
        self.absent = ui.samba.AccountStatus(ui.samba.ABSENT, backend="tdbsam")
        self.present = ui.samba.AccountStatus(ui.samba.PRESENT, 1001, "tdbsam")

    def test_create_combined_uses_single_password_and_reports_partial(self):
        def create_flow(*, before_create, after_password):
            self.assertIsNone(before_create("alice"))
            return after_password("alice", "fixture")
        with (
            patch.object(ui.samba, "inspect_account", return_value=self.absent),
            patch.object(ui, "_ownership_reason", return_value=""),
            patch.object(ui, "_select_create_mode", return_value="both"),
            patch.object(ui, "_uid", return_value=1001),
            patch.object(ui.sshMng, "createSysUser", side_effect=create_flow),
            patch.object(ui, "_perform", side_effect=ui.samba.SambaPassdbError("fixture failure")) as perform,
        ):
            self.assertEqual(ui.create_system_user(), ui.TXT_SAMBA_CREATE_PARTIAL.format(reason="fixture failure"))
            perform.assert_called_once_with("alice", "fixture", self.absent, 1001, "create")

    def test_password_change_cancel_unix_only_and_combined(self):
        with (
            patch.object(ui.samba, "inspect_account", return_value=self.present),
            patch.object(ui, "_ownership_reason", return_value=""),
            patch.object(ui, "_uid", return_value=1001),
            patch.object(ui, "password_state", return_value=SimpleNamespace(locked=True)),
            patch.object(ui, "_select_sync", side_effect=[None, False, True]),
            patch.object(ui.sshMng, "changeSystemUserPwd") as change,
            patch.object(ui, "_perform", return_value=self.present) as perform,
        ):
            self.assertIsNone(ui.change_system_password("alice"))
            change.assert_not_called()
            ui.change_system_password("alice")
            change.assert_called_once_with("alice")
            change.reset_mock()
            change.side_effect = lambda name, after_password: after_password(name, "fixture")
            self.assertIsNone(ui.change_system_password("alice"))
            perform.assert_called_once_with("alice", "fixture", self.present, 1001, "update")

    def test_protected_account_never_calls_samba_mutation(self):
        screen = ui.menu_user_samba()
        screen._mData = SimpleNamespace(selectedUser=SimpleNamespace(userName="root"))
        with patch.object(ui, "_perform") as perform, patch.object(ui, "confirm") as confirm:
            screen.create(None)
            screen.update(None)
            screen.delete(None)
            perform.assert_not_called()
            confirm.assert_not_called()

    def test_unix_delete_cleans_samba_before_removal_and_reports_partial(self):
        def removal(name, ignore, *, expected_uid, before_user_delete):
            self.assertEqual(expected_uid, 1001)
            self.assertIsNone(before_user_delete(name))
            return "userdel failed"
        with (
            patch.object(ui, "_ownership_reason", return_value=""),
            patch.object(ui, "_uid", return_value=1001),
            patch.object(ui.samba, "inspect_account", return_value=self.present),
            patch.object(ui, "confirm", return_value=True),
            patch.object(ui, "_perform", return_value=self.absent) as perform,
            patch.object(remove_instance, "remove_node_instance", side_effect=removal),
        ):
            self.assertEqual(ui.delete_system_user("alice"), ui.TXT_SAMBA_DELETE_PARTIAL.format(reason="userdel failed"))
            perform.assert_called_once_with("alice", None, self.present, 1001, "delete")

    def test_unix_delete_unknown_passdb_is_blocked(self):
        with (
            patch.object(ui, "_ownership_reason", return_value=""),
            patch.object(ui, "_uid", return_value=1001),
            patch.object(ui.samba, "inspect_account", return_value=ui.samba.AccountStatus(ui.samba.UNKNOWN)),
            patch.object(remove_instance, "remove_node_instance") as remove,
        ):
            self.assertEqual(ui.delete_system_user("alice"), ui.TXT_SAMBA_DELETE_UNVERIFIED)
            remove.assert_not_called()

    def test_verified_guarded_delete_checks_backup_before_samba(self):
        entry = SimpleNamespace(pw_uid=1001, pw_dir="/home/alice")
        service = SimpleNamespace(ok=True, exists=lambda: False, running=lambda: False, enabled=lambda: False)
        events = []
        def cleanup(name):
            events.append("samba")
        def remove(name, *, expected_home):
            self.assertEqual(expected_home, "/home/alice")
            events.append("unix")
        with (
            patch.object(remove_instance.pwd, "getpwnam", return_value=entry),
            patch.object(remove_instance.os.path, "islink", return_value=False),
            patch.object(remove_instance.os.path, "exists", return_value=True),
            patch.object(remove_instance, "cls"),
            patch.object(remove_instance, "confirm", side_effect=[True, False, True, False]),
            patch("builtins.input", return_value="alice"),
            patch.object(remove_instance, "c_service_node", return_value=service),
            patch.object(remove_instance, "backup_node_instance_for", side_effect=["failed", remove_instance.TX_OK]),
            patch.object(remove_instance, "remove_system_user", side_effect=remove),
            patch.object(remove_instance, "anyKey"),
        ):
            self.assertTrue(remove_instance.remove_node_instance("alice", True, expected_uid=1001, before_user_delete=cleanup))
            self.assertEqual(events, [])
            self.assertIsNone(remove_instance.remove_node_instance("alice", True, expected_uid=1001, before_user_delete=cleanup))
            self.assertEqual(events, ["samba", "unix"])

    def test_samba_only_menu_actions_follow_state(self):
        screen = ui.menu_user_samba()
        screen._mData = SimpleNamespace(selectedUser=SimpleNamespace(userName="alice"))
        with patch.object(ui, "_ownership_reason", return_value=""), patch.object(screen, "_setAppHeader"):
            for state, choices in [
                (self.absent, ["a"]),
                (self.present, ["p", "s", "d"]),
                (ui.samba.AccountStatus(ui.samba.UNKNOWN), []),
            ]:
                with patch.object(ui.samba, "inspect_account", return_value=state):
                    screen.onShowMenu()
                    self.assertEqual([x.choice for x in screen.menu if x.choice], choices)
