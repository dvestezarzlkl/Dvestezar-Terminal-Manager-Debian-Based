from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.c_menu import c_menu, MenuIdleState


class IdleMenuCoverageTests(unittest.TestCase):
    def test_sftp_parent_protects_every_child_until_config_is_restored(self) -> None:
        from libs.app.menus.app_33_sftpmanagr import menu as sftp

        view = sftp.menu()
        config = {"users": [], "mountpointTemplates": {}}
        with patch.object(sftp, "load_config", return_value=(True, "", config)), patch.object(sftp, "list_users", return_value=[]):
            view.onEnterMenu()
        child = sftp.m_user("fixture", view)
        self.assertTrue(MenuIdleState((view, child), 100).safe_to_close)
        view.cfg["mountpointTemplates"]["pending"] = {}
        self.assertFalse(MenuIdleState((view, child), 100).safe_to_close)
        view.cfg = deepcopy(view._idle_saved_cfg)
        self.assertTrue(view.idleExitSafe)
        view.changed = True
        self.assertFalse(MenuIdleState((view, child), 100).safe_to_close)
        view.changed = False
        with patch.object(sftp, "confirm") as confirm:
            self.assertIsNone(view.callExitMenu(None, idle=True))
        confirm.assert_not_called()

    def test_firewall_rule_and_port_edits_stay_in_memory_until_explicit_save(self) -> None:
        from libs.app.menus.app_40_firewall import menu_rules, menu_ports

        rule = menu_rules.FirewallRuleEditorMenu()
        parent = menu_rules.FirewallRulesMenu()
        self.assertTrue(MenuIdleState((parent, rule), 100).safe_to_close)
        rule._update(name="unsaved-fixture")
        self.assertFalse(MenuIdleState((parent, rule), 100).safe_to_close)
        self.assertIsNone(rule.result)
        rule.draft = deepcopy(rule._idle_saved_rule)
        self.assertTrue(rule.idleExitSafe)

        ports = menu_ports.FirewallPortEditorMenu("destination", "80")
        self.assertTrue(ports.idleExitSafe)
        with patch.object(menu_ports, "prompt", return_value="8080"):
            ports.edit_direct(None)
        self.assertFalse(ports.idleExitSafe)
        self.assertIsNone(ports.result)
        ports.direct = "80"
        self.assertTrue(ports.idleExitSafe)

    def test_node_red_shared_cfg_guards_instance_and_user_views(self) -> None:
        from libs.app.menus.app_20_node_red.menu_edit_node_instance import menuEdit_edit_nodeInstance
        from libs.app.menus.app_20_node_red.menu_edit_node_instance_service import menuEdit_edit_nodeInstance_service
        from libs.app.menus.app_20_node_red.menu_edit_node_instance_user import menuEdit_edit_nodeInstance_user
        from libs.app.menus.app_20_node_red.menu_NodeUser import menuEdit_nodeUser
        from libs.app.menus.app_20_node_red.menu_data_classes import menu_data

        config = SimpleNamespace(changed=False, save=Mock())
        for cls in (menuEdit_edit_nodeInstance, menuEdit_edit_nodeInstance_service):
            view = cls()
            self.assertFalse(view.idleExitSafe)
            view.cfg = config
            self.assertTrue(view.idleExitSafe)
            config.changed = True
            self.assertFalse(view.idleExitSafe)
            config.changed = False
        for cls in (menuEdit_edit_nodeInstance_user, menuEdit_nodeUser):
            view = cls()
            self.assertFalse(view.idleExitSafe)
            view._mData = menu_data("fixture", config)
            self.assertTrue(view.idleExitSafe)
            config.changed = True
            self.assertFalse(view.idleExitSafe)
            config.changed = False
        config.save.assert_not_called()

    def test_uart_failed_save_is_protected_until_a_successful_retry(self) -> None:
        from libs.app.menus.app_35_uart import menu as uart

        view = uart.menu()
        with patch.object(uart, "load_settings", return_value=uart.UartSettings()):
            view.onEnterMenu()
        self.assertTrue(view.idleExitSafe)
        with patch.object(view, "_select_value", return_value=115200), patch.object(uart, "save_settings", side_effect=OSError("test failure")):
            result = view.select_baudrate(None)
        self.assertTrue(result.hasError)
        self.assertFalse(view.idleExitSafe)
        with patch.object(view, "_select_value", return_value=115200), patch.object(uart, "save_settings"):
            result = view.select_baudrate(None)
        self.assertFalse(result.hasError)
        self.assertTrue(view.idleExitSafe)

    def test_persisted_ssh_policy_view_can_expire_without_applying_it(self) -> None:
        from libs.app.menus.app_30_ssh import menu_user_access_policy as access

        view = access.menu_user_access_policy()
        view.idleExitCheck = lambda state: True
        view.onEnterMenu = Mock()
        with (
            patch.object(c_menu, "run_refresh"),
            patch("libs.JBLibs.c_menu.getKey", return_value=None),
            patch("libs.JBLibs.c_menu.sleep"),
            patch("libs.JBLibs.c_menu.cls"),
            patch.object(view, "apply") as apply,
        ):
            self.assertIsNone(view.run())
        apply.assert_not_called()
        view.onEnterMenu.assert_called_once()
