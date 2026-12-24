from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from libs.app import mail_hlp, runtime_flags
from libs.app.hub import menu as hub_menu
from libs.app.hub.menu import HubSettingsMenu
from libs.app.hub.models import HubState, HubStatus
from libs.app.menus import menuBoss
from libs.app.menus.app_20_node_red import handover_mail
from libs.app.menus.app_20_node_red import menu as node_red_menu
from libs.app.menus.app_30_ssh import menu as ssh_menu
from libs.app.menus.app_30_ssh import menu_user_key_edit as ssh_key_menu
from libs.app.menus.app_30_ssh import ssh_mail_hlp
from libs.app.menus.app_33_sftpmanagr import menu as sftp_menu
from libs.app.menus.app_33_sftpmanagr import menu_templates as sftp_template_menu
from libs.app.menus.app_33_sftpmanagr import sftp_manager_hlp as sftp_hlp


PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPayload user@example"
PRIVATE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-test-data\n-----END OPENSSH PRIVATE KEY-----"


class MenuAndMailFeedbackTests(unittest.TestCase):
    def configured_mail(self):
        return patch.multiple(
            mail_hlp.app_cfg,
            MAIL_SMTP_HOST="smtp.example.test",
            MAIL_SMTP_PORT=465,
            MAIL_SMTP_USER="service@example.test",
            MAIL_SMTP_PASSWORD="secret-value",
            MAIL_SMTP_MODE="ssl",
            MAIL_FROM="",
            MAIL_TIMEOUT=12,
        )

    @staticmethod
    def _menu_item(menu, choice: str):
        return next(
            item for item in menu
            if item is not None and getattr(item, "choice", None) == choice
        )

    def test_centrally_managed_app_settings_are_locked_without_override(self):
        previous_applied = menuBoss.cfg.SETTINGS_LAST_APPLIED
        runtime_flags._set_local_settings_override_for_tests(False)
        try:
            menuBoss.cfg.SETTINGS_LAST_APPLIED = "hub:1,smtp:1"
            settings = menuBoss.m_mail_settings()
            settings.onShowMenu()
            self.assertFalse(self._menu_item(settings.menu, "b").hidden)
            for choice in ("h", "p", "u", "w", "o", "f", "a"):
                self.assertTrue(self._menu_item(settings.menu, choice).hidden)
            self.assertFalse(self._menu_item(settings.menu, "s").hidden)
            self.assertFalse(self._menu_item(settings.menu, "g").hidden)
            self.assertFalse(self._menu_item(settings.menu, "t").hidden)

            with patch.object(
                hub_menu.hub_runtime,
                "status",
                HubStatus(HubState.SCHEMA_OUTDATED, "schema 2, expected 3"),
            ):
                hub_settings = HubSettingsMenu()
                hub_settings.onShowMenu()
            self.assertTrue(self._menu_item(hub_settings.menu, "e").hidden)
            for choice in ("h", "p", "u", "w", "d", "x", "o"):
                item = self._menu_item(hub_settings.menu, choice)
                self.assertFalse(item.hidden)
                self.assertFalse(item.enabled)
                self.assertIn(hub_menu.TXT_HUB_CENTRAL_MANAGED, item.atRight)
            # The new scheduler mode is local and is never centrally managed.
            self.assertFalse(self._menu_item(hub_settings.menu, "a").hidden)
            for choice in ("t", "i", "s"):
                self.assertFalse(self._menu_item(hub_settings.menu, choice).hidden)
            self.assertFalse(self._menu_item(hub_settings.menu, "s").enabled)
        finally:
            menuBoss.cfg.SETTINGS_LAST_APPLIED = previous_applied
            runtime_flags._set_local_settings_override_for_tests(False)

    def test_local_settings_override_reveals_managed_editors(self):
        previous_applied = menuBoss.cfg.SETTINGS_LAST_APPLIED
        runtime_flags._set_local_settings_override_for_tests(True)
        try:
            menuBoss.cfg.SETTINGS_LAST_APPLIED = "hub:1,smtp:1[keep=from_address]"
            settings = menuBoss.m_mail_settings()
            settings.onShowMenu()
            for choice in ("b", "h", "p", "u", "w", "o", "f", "a"):
                self.assertFalse(self._menu_item(settings.menu, choice).hidden)
            hub_settings = HubSettingsMenu()
            hub_settings.onShowMenu()
            for choice in ("e", "a", "h", "p", "u", "w", "d", "x", "o", "t", "i", "s"):
                self.assertFalse(self._menu_item(hub_settings.menu, choice).hidden)
        finally:
            menuBoss.cfg.SETTINGS_LAST_APPLIED = previous_applied
            runtime_flags._set_local_settings_override_for_tests(False)

    def test_preserved_central_field_stays_locally_visible(self):
        previous_applied = menuBoss.cfg.SETTINGS_LAST_APPLIED
        runtime_flags._set_local_settings_override_for_tests(False)
        try:
            menuBoss.cfg.SETTINGS_LAST_APPLIED = "smtp:1[keep=from_address]"
            settings = menuBoss.m_mail_settings()
            settings.onShowMenu()
            self.assertTrue(self._menu_item(settings.menu, "h").hidden)
            self.assertFalse(self._menu_item(settings.menu, "f").hidden)
        finally:
            menuBoss.cfg.SETTINGS_LAST_APPLIED = previous_applied
            runtime_flags._set_local_settings_override_for_tests(False)

    def test_component_version_resolver_and_current_menus(self):
        class LegacyMenu:
            __VERSION__ = "9.8.7"

        class MissingVersion:
            pass

        self.assertEqual(menuBoss._get_menu_version(LegacyMenu), "9.8.7")
        self.assertEqual(menuBoss._get_menu_version(MissingVersion), "")
        self.assertEqual(menuBoss._format_menu_version("3.5.0"), "v. 3.5.0")
        self.assertEqual(menuBoss._format_menu_version(""), "?")
        for menu_cls in (node_red_menu.menu, ssh_menu.menu, sftp_menu.menu):
            self.assertEqual(menuBoss._get_menu_version(menu_cls), menu_cls._VERSION_)
        self.assertEqual(node_red_menu.menu._VERSION_, "1.1.1")
        self.assertEqual(ssh_menu.menu._VERSION_, "1.5.12")
        self.assertEqual(sftp_menu.menu._VERSION_, "1.3.13")

    def test_global_host_context_uses_fqdn_and_home_avoids_duplicate(self):
        original = menuBoss.c_menu.globalTitle
        try:
            with patch.object(
                menuBoss.cfg,
                "machineInfo",
                SimpleNamespace(
                    hostname_full="server-01.example.test",
                    static_hostname="server-01",
                ),
            ):
                menuBoss._configure_global_menu_context()
                title = menuBoss.c_menu.globalTitle()
                self.assertIn(("Host", "server-01.example.test"), list(title))
                self.assertFalse(menuBoss.menuBoss.showGlobalTitle)
        finally:
            menuBoss.c_menu.globalTitle = original

    def test_sftp_key_menu_displays_actual_mail_recipients(self):
        cfg = {
            "adminMail": "admin@example.test",
            "users": [{"sftpuser": "alice", "mail": "alice@example.test"}],
        }
        parent = SimpleNamespace(cfg=cfg, basicTitle=lambda **kwargs: None)
        keys_menu = sftp_menu.m_user_keys("alice", parent, cfg["users"][0])
        keys_menu.onEnterMenu()
        with patch.object(
            sftp_menu, "hlp_list_keys", return_value=[
                ("key-comment", "stored-key", True),
                ("second-comment", "second-stored-key", False),
            ]
        ):
            keys_menu.onShowMenu()
        listed = self._menu_item(keys_menu.menu, "1")
        self.assertIn("alice@example.test", listed.label)
        self.assertNotIn("stored-key", listed.label)
        self.assertEqual(listed.data, "stored-key")
        self.assertEqual(self._menu_item(keys_menu.menu, "2").data, "second-stored-key")

        for private in ("", PRIVATE_KEY):
            action = sftp_menu.m_key_actions("alice", parent, "stored-key", "key-comment")
            with patch.object(
                sftp_menu, "get_printable_keys", return_value=(True, (PUBLIC_KEY, private))
            ):
                action.onEnterMenu()
            action.onShowMenu()
            send = self._menu_item(action.menu, "m")
            self.assertTrue(send.enabled)
            self.assertEqual(send.atRight, "admin@example.test, alice@example.test")

        cfg["users"][0].pop("mail")
        with patch.object(
            sftp_menu, "hlp_list_keys", return_value=[("key-comment", "stored-key", False)]
        ):
            keys_menu.onShowMenu()
        self.assertIn("admin@example.test", self._menu_item(keys_menu.menu, "1").label)
        action.onShowMenu()
        self.assertEqual(self._menu_item(action.menu, "m").atRight, "admin@example.test")

        cfg.pop("adminMail")
        with patch.object(sftp_menu.mail_hlp, "get_fallback_admin_mail", return_value=""):
            action.onShowMenu()
            send = self._menu_item(action.menu, "m")
            self.assertFalse(send.enabled)
            self.assertEqual(send.atRight, sftp_menu.TXT_SFTP_MENU_ADMIN_MAIL_NOT_SET)

    def test_sftp_key_menu_with_fallback_admin_and_user(self):
        cfg = {"users": [{"sftpuser": "alice", "mail": "alice@example.test"}]}
        parent = SimpleNamespace(cfg=cfg, basicTitle=lambda **kwargs: None)
        action = sftp_menu.m_key_actions("alice", parent, "stored-key", "comment")
        with patch.object(
            sftp_menu, "get_printable_keys", return_value=(True, (PUBLIC_KEY, PRIVATE_KEY))
        ):
            action.onEnterMenu()
        with patch.object(
            sftp_menu.mail_hlp, "get_fallback_admin_mail", return_value="backup@example.test"
        ):
            action.onShowMenu()
        send = self._menu_item(action.menu, "m")
        self.assertTrue(send.enabled)
        self.assertEqual(send.atRight, "backup@example.test, alice@example.test")

    def test_sftp_tables_keep_numbered_users_and_exact_mount_records(self):
        long_path = "/srv/" + "long-directory-" * 5
        cfg = {
            "users": [
                {"sftpuser": "zeta", "sftpcerts": ["fixture"]},
                {
                    "sftpuser": "alpha",
                    "sftpmounts": {"docs": long_path, "shared": "/srv/shared"},
                    "sftpcerts": [],
                },
            ],
        }
        overview = sftp_menu.menu()
        overview.cfg = cfg
        overview.users = cfg["users"]
        with (
            patch.object(sftp_menu, "get_sftp_backup_stats", return_value=(0, 0)),
            patch.object(sftp_menu, "cifs_exists", return_value=True),
            patch.object(sftp_menu, "services_summary", return_value=""),
        ):
            overview.onShowMenu()

        self.assertEqual(self._menu_item(overview.menu, "1").onSelect.username, "zeta")
        user = self._menu_item(overview.menu, "2").onSelect
        self.assertEqual(user.username, "alpha")
        self.assertIn("|", self._menu_item(overview.menu, "2").label)

        mounts = sftp_menu.m_user_mountpoints(user.username, overview, cfg["users"][1])
        mounts.onEnterMenu()
        mounts.onShowMenu()
        for index, record in enumerate(mounts.mounts, start=1):
            row = self._menu_item(mounts.menu, str(index))
            self.assertIs(row.data, record)
            if record.label == "docs":
                self.assertEqual(row.data.path, long_path)
                self.assertIn("…", row.label)
        self.assertEqual({record.label for record in mounts.mounts}, {"docs", "shared"})

    def test_sftp_mountpoint_add_honors_read_only_selection(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {},
                "pointsSet": {},
            }]
        }
        main_menu = SimpleNamespace(cfg=cfg, changed=False)
        submenu = sftp_menu.m_user_mountpoints("alice", main_menu, cfg["users"][0])
        submenu.cfg = cfg
        selected = SimpleNamespace(item=SimpleNamespace(data="R"))

        with patch.object(sftp_menu, "cls"), patch.object(
            sftp_menu, "get_input", return_value="docs"
        ), patch.object(
            sftp_menu, "selectDir", return_value=Path("/srv/docs")
        ), patch.object(
            sftp_menu, "select", return_value=selected
        ):
            submenu.add_mountpoint(SimpleNamespace())

        self.assertEqual(cfg["users"][0]["sftpmounts"]["docs"], "/srv/docs")
        self.assertFalse(cfg["users"][0]["pointsSet"]["docs"]["rw"])
        self.assertTrue(sftp_hlp.get_mountpointReadOnlyStatus(cfg, "alice", "docs"))
        self.assertTrue(main_menu.changed)

    def test_sftp_template_overview_rapid_arrows_enter_existing_detail(self):
        from libs.JBLibs import c_menu as c_menu_module, term as term_module

        main = sftp_menu.menu()
        main.cfg = {
            "users": [],
            "mountpointTemplates": {"webdev": {"mounts": {}}},
        }
        main.changed = False
        overview = sftp_template_menu.m_mountpoint_templates(main)

        def refresh(*args):
            if overview.menuRecycle:
                overview.onShowMenu()
            if overview._selectedItem is None:
                overview.nextItem()
            return True

        # The real c_menu.run and real getKey see both arrows back-to-back.
        # Enter must open the first template, not select another command.
        # Also ignore an unsupported CSI key arriving between navigation and Enter.
        stream = list("\x1b[B\x1b[B\x1b[99~\r\x1b") + [False]
        with (
            patch.object(overview, "run_refresh", side_effect=refresh),
            patch.object(term_module, "getK", side_effect=stream),
            patch.object(term_module, "set_nonBlocking_terminal_input"),
            patch.object(term_module, "reset_and_restore_terminal"),
            patch.object(c_menu_module, "sleep"),
            patch.object(c_menu_module, "cls"),
            patch.object(sftp_template_menu.m_mountpoint_template, "run", autospec=True, return_value=None) as detail,
        ):
            overview.run()
        detail.assert_called_once()
        self.assertEqual(detail.call_args.args[0].template_name, "webdev")
        self.assertFalse(main.changed)

    def test_sftp_template_user_navigation_and_delete_guard_refresh(self):
        from libs.JBLibs.term import text_remove_terminal_ASCII_ESC

        main = sftp_menu.menu()
        main.cfg = {
            "users": [{"sftpuser": "developer", "mountTemplates": ["webdev"], "sftpmounts": {}, "sftpcerts": []}],
            "mountpointTemplates": {"webdev": {"mounts": {
                "mp_docs": {"label": "docs", "path": "/srv/" + "directory-" * 8},
            }}},
        }
        main.changed = False
        overview = sftp_template_menu.m_mountpoint_templates(main)
        overview.onShowMenu()
        entry = next(item for item in overview.menu if getattr(item, "choice", None) == "1")
        cells = text_remove_terminal_ASCII_ESC(entry.label).split("|")
        self.assertEqual([cell.strip() for cell in cells], ["webdev", "1", "1"])
        detail = entry.onSelect
        detail.onShowMenu()
        mount = self._menu_item(detail.menu, "1")
        self.assertEqual(mount.data, "mp_docs")
        self.assertIn("…", mount.label)
        delete_item = next(item for item in detail.menu if getattr(item, "choice", None) == "d")
        self.assertFalse(delete_item.enabled)
        with patch.object(sftp_template_menu, "confirm") as confirmation:
            self.assertTrue(detail.delete_this_template(delete_item).err)
            confirmation.assert_not_called()
        self.assertFalse(main.changed)
        users_item = next(item for item in detail.menu if getattr(item, "choice", None) == "u")
        self.assertEqual(users_item.atRight, sftp_template_menu.TXT_SFTP_MENU_QTY.format(count=1))
        users_menu = users_item.onSelect
        users_menu.onShowMenu()
        link = next(item for item in users_menu.menu if getattr(item, "choice", None) == "1")
        self.assertIsInstance(link.onSelect, sftp_menu.m_user)
        self.assertIs(link.onSelect.mainMenu, main)
        self.assertEqual(link.onSelect.username, "developer")
        user_menu = link.onSelect
        user_menu.onEnterMenu()
        user_menu.onShowMenu()
        assigned = next(item for item in user_menu.menu if getattr(item, "choice", None) == "t").onSelect
        assigned.onShowMenu()
        toggle = self._menu_item(assigned.menu, "1")
        self.assertEqual(toggle.data, "webdev")
        self.assertIn(sftp_template_menu.TXT_SFTP_MENU_TEMPLATE_ASSIGNED, toggle.label)
        with patch.object(sftp_template_menu, "confirm", return_value=True):
            self.assertFalse(assigned.toggle_template(toggle).err)
        users_menu.onShowMenu()
        self.assertFalse(any(getattr(item, "choice", None) == "1" for item in users_menu.menu))
        detail.onShowMenu()
        self.assertTrue(next(item for item in detail.menu if getattr(item, "choice", None) == "d").enabled)
        self.assertEqual(next(item for item in detail.menu if getattr(item, "choice", None) == "u").atRight,
                         sftp_template_menu.TXT_SFTP_MENU_QTY.format(count=0))
        overview.onShowMenu()
        updated = self._menu_item(overview.menu, "1")
        cells = text_remove_terminal_ASCII_ESC(updated.label).split("|")
        self.assertEqual([cell.strip() for cell in cells], ["webdev", "1", "0"])
        self.assertTrue(main.changed)

    def test_sftp_template_rename_menu_cancel_noop_and_success(self):
        cfg = {"users": [], "mountpointTemplates": {"webdev": {"mounts": {}}, "existing": {"mounts": {}}}}
        main = SimpleNamespace(cfg=cfg, changed=False, basicTitle=lambda **kwargs: None)
        detail = sftp_template_menu.m_mountpoint_template("webdev", main)
        for name in (None, "webdev", "existing"):
            with patch.object(sftp_template_menu, "get_input", return_value=name):
                detail.rename_this_template(SimpleNamespace())
            self.assertFalse(main.changed)
            self.assertEqual(detail.template_name, "webdev")
        with patch.object(sftp_template_menu, "get_input", return_value="renamed"):
            result = detail.rename_this_template(SimpleNamespace())
        self.assertFalse(result.err)
        self.assertTrue(main.changed)
        self.assertEqual(detail.template_name, "renamed")
        self.assertIn("renamed", cfg["mountpointTemplates"])
        self.assertNotIn("webdev", cfg["mountpointTemplates"])

    def test_sftp_template_mountpoint_add_normalizes_selectdir_path(self):
        cfg = {"users": [], "mountpointTemplates": {"webs_dev": {"mounts": {}}}}
        main_menu = SimpleNamespace(cfg=cfg, changed=False, basicTitle=lambda **kwargs: None)
        submenu = sftp_template_menu.m_mountpoint_template("webs_dev", main_menu)

        with patch.object(
            sftp_template_menu, "get_input", return_value="web1"
        ), patch.object(
            sftp_template_menu, "selectDir", return_value=Path("/var/www/html")
        ):
            result = submenu.add_mountpoint(SimpleNamespace())

        mounts = cfg["mountpointTemplates"]["webs_dev"]["mounts"]
        self.assertEqual(len(mounts), 1)
        row = next(iter(mounts.values()))
        self.assertEqual(row["label"], "web1")
        self.assertEqual(row["path"], "/var/www/html")
        self.assertIsInstance(row["path"], str)
        self.assertTrue(main_menu.changed)
        self.assertFalse(bool(getattr(result, "err", None)))

    def test_sftp_template_only_user_count_and_cifs_preflight_use_resolved_mounts(self):
        cfg = {
            "mountpointTemplates": {
                "test": {
                    "mounts": {
                        "mp_tmp": {"label": "tmp", "path": "/tmp"},
                        "mp_var": {"label": "var", "path": "/var"},
                    }
                }
            },
            "users": [{
                "sftpuser": "testovaci_user",
                "sambaVault": True,
                "sftpmounts": {},
                "mountTemplates": ["test"],
                "templatePoints": {
                    "mp_tmp": {"enabled": True, "rw": True},
                },
                "sftpcerts": [],
            }],
        }

        records, errors = sftp_menu.list_user_mountpoint_records(cfg, "testovaci_user")
        self.assertEqual(errors, [])
        self.assertEqual(len(records), 2)
        self.assertTrue(sftp_hlp.config_requires_cifs(cfg))

        cfg["users"][0]["templatePoints"]["mp_tmp"]["enabled"] = False
        self.assertFalse(sftp_hlp.config_requires_cifs(cfg))

    def test_sftp_mountpoint_add_escape_selection_does_not_crash(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {},
                "pointsSet": {},
            }]
        }
        main_menu = SimpleNamespace(cfg=cfg, changed=False)
        submenu = sftp_menu.m_user_mountpoints("alice", main_menu, cfg["users"][0])
        submenu.cfg = cfg

        with patch.object(sftp_menu, "cls"), patch.object(
            sftp_menu, "get_input", return_value="docs"
        ), patch.object(
            sftp_menu, "selectDir", return_value="/srv/docs"
        ), patch.object(
            sftp_menu, "select", return_value=SimpleNamespace(item=None)
        ):
            result = submenu.add_mountpoint(SimpleNamespace())

        self.assertFalse(main_menu.changed)
        self.assertEqual(cfg["users"][0]["sftpmounts"], {})
        self.assertIsNotNone(result.err)

    def test_sftp_mountpoint_action_escape_selection_does_not_crash(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {"docs": "/srv/docs"},
                "pointsSet": {"docs": {"rw": False}},
            }]
        }
        main_menu = SimpleNamespace(cfg=cfg, changed=False)
        submenu = sftp_menu.m_user_mountpoints("alice", main_menu, cfg["users"][0])
        submenu.cfg = cfg

        with patch.object(
            sftp_menu, "select", return_value=SimpleNamespace(item=None)
        ):
            result = submenu.modify_mountpoint(SimpleNamespace(data="docs"))

        self.assertFalse(main_menu.changed)
        self.assertIsNotNone(result.err)

    def test_sftp_mountpoint_path_edit_keeps_alias_for_apply_diff(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {"docs": "/srv/old"},
                "pointsSet": {"docs": {"rw": False}},
            }]
        }
        main_menu = SimpleNamespace(cfg=cfg, changed=False)
        submenu = sftp_menu.m_user_mountpoints("alice", main_menu, cfg["users"][0])
        submenu.cfg = cfg
        selected = SimpleNamespace(item=SimpleNamespace(data="P"))
        record = sftp_menu.list_user_mountpoint_records(cfg, "alice")[0][0]

        with patch.object(
            sftp_menu, "select", return_value=selected
        ), patch.object(
            sftp_menu.os.path, "isdir", return_value=True
        ), patch.object(
            sftp_menu, "selectDir", return_value="/srv/new"
        ) as select_dir:
            submenu.modify_mountpoint(SimpleNamespace(data=record))

        self.assertEqual(select_dir.call_args.args[0], "/srv/old")
        self.assertEqual(cfg["users"][0]["sftpmounts"]["docs"], "/srv/new")
        self.assertEqual(cfg["users"][0]["pointsSet"]["docs"]["rw"], False)
        self.assertTrue(main_menu.changed)

    def test_sftp_mountpoint_path_edit_falls_back_to_root_when_current_path_missing(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {"docs": "/srv/missing"},
                "pointsSet": {"docs": {"rw": False}},
            }]
        }
        main_menu = SimpleNamespace(cfg=cfg, changed=False)
        submenu = sftp_menu.m_user_mountpoints("alice", main_menu, cfg["users"][0])
        submenu.cfg = cfg
        selected = SimpleNamespace(item=SimpleNamespace(data="P"))
        record = sftp_menu.list_user_mountpoint_records(cfg, "alice")[0][0]

        with patch.object(
            sftp_menu, "select", return_value=selected
        ), patch.object(
            sftp_menu.os.path, "isdir", return_value=False
        ) as is_dir, patch.object(
            sftp_menu, "selectDir", return_value=None
        ) as select_dir:
            submenu.modify_mountpoint(SimpleNamespace(data=record))

        is_dir.assert_called_once_with("/srv/missing")
        self.assertEqual(select_dir.call_args.args[0], "/")
        self.assertFalse(main_menu.changed)

    def test_sftp_exit_without_changes_does_not_prompt(self):
        main_menu = sftp_menu.menu()
        main_menu.changed = False

        with patch.object(sftp_menu, "confirm") as confirm_mock:
            self.assertIsNone(main_menu.onExitMenu())

        confirm_mock.assert_not_called()

    def test_sftp_exit_with_changes_can_be_vetoed(self):
        main_menu = sftp_menu.menu()
        main_menu.changed = True

        with patch.object(sftp_menu, "confirm", return_value=False) as confirm_mock:
            result = main_menu.onExitMenu()

        self.assertIs(result, False)
        confirm_mock.assert_called_once_with(sftp_menu.TXT_SFTP_MENU_EXIT_UNSAVED_CONFIRM)

    def test_sftp_exit_with_changes_can_discard_after_confirmation(self):
        main_menu = sftp_menu.menu()
        main_menu.changed = True

        with patch.object(sftp_menu, "confirm", return_value=True) as confirm_mock:
            result = main_menu.onExitMenu()

        self.assertIsNone(result)
        confirm_mock.assert_called_once_with(sftp_menu.TXT_SFTP_MENU_EXIT_UNSAVED_CONFIRM)

    def test_sftp_apply_reloads_persisted_config_for_next_edit(self):
        old_cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {"docs": "/srv/old"},
                "pointsSet": {"docs": {"rw": False}},
            }]
        }
        fresh_cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {"docs": "/srv/old"},
                "pointsSet": {"docs": {"rw": False}},
            }]
        }
        main_menu = sftp_menu.menu()
        main_menu.cfg = old_cfg
        main_menu.users = old_cfg["users"]
        main_menu.changed = True

        with patch.object(
            sftp_menu, "apply_changes", return_value=(True, None)
        ) as apply_mock, patch.object(
            sftp_menu, "load_config", return_value=(True, None, fresh_cfg)
        ) as load_mock, patch.object(
            sftp_menu, "anyKey"
        ):
            result = main_menu.apply_changes(SimpleNamespace())

        apply_mock.assert_called_once_with(cfg=old_cfg, save=True)
        load_mock.assert_called_once_with()
        self.assertIs(main_menu.cfg, fresh_cfg)
        self.assertIs(main_menu.users[0], fresh_cfg["users"][0])
        self.assertFalse(main_menu.changed)
        self.assertEqual(result.ok, sftp_menu.TXT_SFTP_MENU_CHANGES_APPLIED)

    def test_sftp_helper_failed_apply_does_not_persist_unapplied_config(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {},
            }]
        }

        def fail_create_user(*, cfg, errors_out):
            errors_out.append("synthetic reconcile failure")
            return None

        with patch.object(
            sftp_hlp, "check_config_valid", return_value=(True, None)
        ), patch.object(
            sftp_hlp, "config_requires_cifs", return_value=False
        ), patch.object(
            sftp_hlp.smbHelp, "beginBatch"
        ), patch.object(
            sftp_hlp.smbHelp, "endBatch", return_value=True
        ), patch.object(
            sftp_hlp, "createUserFromJson", side_effect=fail_create_user
        ), patch.object(
            sftp_hlp, "save_config"
        ) as save_mock, patch.object(
            sftp_hlp, "restart_sshd"
        ) as restart_mock:
            ok, error = sftp_hlp.apply_changes(cfg=cfg, save=True)

        self.assertFalse(ok)
        self.assertIn("synthetic reconcile failure", error)
        save_mock.assert_not_called()
        restart_mock.assert_not_called()

    def test_sftp_helper_reports_nonempty_managed_target_with_recovery(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {"docs": "/srv/docs"},
            }]
        }
        target = "/home_sftp_users/alice/__sftp__/docs"
        concrete_error = sftp_hlp.ManagedCIFSTargetNotEmptyError(target)

        with patch.object(
            sftp_hlp, "check_config_valid", return_value=(True, None)
        ), patch.object(
            sftp_hlp, "config_requires_cifs", return_value=False
        ), patch.object(
            sftp_hlp.smbHelp, "beginBatch"
        ), patch.object(
            sftp_hlp.smbHelp, "endBatch", return_value=False
        ), patch.object(
            sftp_hlp.smbHelp, "lastError", concrete_error
        ), patch.object(
            sftp_hlp, "createUserFromJson", return_value=[SimpleNamespace()]
        ):
            ok, error = sftp_hlp.apply_changes(cfg=cfg, save=True)

        self.assertFalse(ok)
        self.assertEqual(
            error,
            sftp_hlp.TXT_SFTP_HLP_SAMBA_TARGET_NOT_EMPTY.format(path=target),
        )
        self.assertIn(target, error)

    def test_sftp_helper_persists_only_after_successful_apply(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {},
            }]
        }

        with patch.object(
            sftp_hlp, "check_config_valid", return_value=(True, None)
        ), patch.object(
            sftp_hlp, "config_requires_cifs", return_value=False
        ), patch.object(
            sftp_hlp.smbHelp, "beginBatch"
        ), patch.object(
            sftp_hlp.smbHelp, "endBatch", return_value=True
        ), patch.object(
            sftp_hlp, "createUserFromJson", return_value=[SimpleNamespace()]
        ), patch.object(
            sftp_hlp, "_get_sftp_backup_root", return_value="/var/backups/sftpusers"
        ), patch.object(
            sftp_hlp, "uninstallUnwantedUsers", return_value=True
        ) as uninstall_mock, patch.object(
            sftp_hlp, "restart_sshd", return_value=True
        ) as restart_mock, patch.object(
            sftp_hlp.smbHelp, "reconcileAllManagedCIFS", return_value=0
        ) as reconcile_mock, patch.object(
            sftp_hlp, "sync_cifs_reconcile_service", return_value=False
        ) as service_mock, patch.object(
            sftp_hlp.smbHelp, "assertManagedCIFSInvariant", return_value=0
        ) as invariant_mock, patch.object(
            sftp_hlp, "save_config"
        ) as save_mock:
            ok, error = sftp_hlp.apply_changes(cfg=cfg, save=True)

        self.assertTrue(ok, error)
        uninstall_mock.assert_called_once_with(
            cfg=cfg, backup_root="/var/backups/sftpusers"
        )
        restart_mock.assert_called_once_with()
        reconcile_mock.assert_called_once_with(
            allow_samba_restart=True,
            settle_timeout=0.0,
        )
        service_mock.assert_called_once_with()
        invariant_mock.assert_called_once_with()
        save_mock.assert_called_once_with(cfg, sftp_hlp.getDefaultEtcConfigPath())

    def test_sftp_helper_final_cifs_invariant_failure_prevents_persist(self):
        cfg = {
            "users": [{
                "sftpuser": "alice",
                "sambaVault": True,
                "sftpmounts": {},
            }]
        }
        with (
            patch.object(sftp_hlp, "check_config_valid", return_value=(True, None)),
            patch.object(sftp_hlp, "config_requires_cifs", return_value=False),
            patch.object(sftp_hlp.smbHelp, "beginBatch"),
            patch.object(sftp_hlp.smbHelp, "endBatch", return_value=True),
            patch.object(
                sftp_hlp,
                "createUserFromJson",
                return_value=[SimpleNamespace()],
            ),
            patch.object(
                sftp_hlp,
                "_get_sftp_backup_root",
                return_value="/var/backups/sftpusers",
            ),
            patch.object(sftp_hlp, "uninstallUnwantedUsers", return_value=True),
            patch.object(sftp_hlp, "restart_sshd", return_value=True),
            patch.object(
                sftp_hlp.smbHelp,
                "reconcileAllManagedCIFS",
                side_effect=RuntimeError("missing existing user mount"),
            ),
            patch.object(sftp_hlp, "sync_cifs_reconcile_service") as service,
            patch.object(sftp_hlp, "save_config") as save,
        ):
            ok, error = sftp_hlp.apply_changes(cfg=cfg, save=True)

        self.assertFalse(ok)
        self.assertIn("missing existing user mount", error)
        service.assert_not_called()
        save.assert_not_called()

    def test_sftp_uninstall_all_uses_secure_backup_root(self):
        with patch.object(
            sftp_hlp, "_get_sftp_backup_root", return_value="/var/backups/sftpusers"
        ) as backup_root, patch.object(
            sftp_hlp, "unInstAll", return_value=True
        ) as uninstall:
            ok, error = sftp_hlp.uninstall_all_users()

        self.assertTrue(ok, error)
        backup_root.assert_called_once_with(create=True)
        uninstall.assert_called_once_with(backup_root="/var/backups/sftpusers")

    def test_shared_mail_transport_prints_delivery_progress(self):
        output = io.StringIO()
        with self.configured_mail(), patch.object(
            mail_hlp,
            "send_smtp_message",
            return_value=(True, None),
        ), redirect_stdout(output):
            ok, error = mail_hlp.send_mail(
                ["recipient@example.test"],
                "Subject",
                "Body",
            )

        self.assertTrue(ok, error)
        self.assertIn(mail_hlp.TX_MAIL_SENDING, output.getvalue())

    def test_node_red_prints_generation_before_shared_send(self):
        output = io.StringIO()
        with patch.object(
            handover_mail,
            "collect_handover_data",
            return_value=SimpleNamespace(),
        ), patch.object(
            handover_mail,
            "render_handover_mail",
            return_value=("subject", "text", "html"),
        ), patch.object(
            handover_mail.mail_hlp,
            "send_mail",
            return_value=(True, None),
        ), redirect_stdout(output):
            ok, error = handover_mail.send_handover_mail(
                "competition",
                SimpleNamespace(),
                recipient="owner@example.test",
            )

        self.assertTrue(ok, error)
        self.assertIn(handover_mail.TXT_HANDOVER_GENERATING, output.getvalue())

    def test_ssh_prints_generation_before_shared_send(self):
        output = io.StringIO()
        with patch.object(
            ssh_mail_hlp.ssh_key_bundle,
            "read_managed_key_pair",
            return_value=(True, (PUBLIC_KEY, PRIVATE_KEY), None),
        ), patch.object(
            ssh_mail_hlp,
            "build_key_mail_payload",
            return_value=("subject", "text", "html", []),
        ), patch.object(
            ssh_mail_hlp.mail_hlp,
            "send_mail",
            return_value=(True, None),
        ), redirect_stdout(output):
            ok, error = ssh_mail_hlp.send_managed_key_by_mail(
                "alice",
                "work-key",
                "alice@example.test",
            )

        self.assertTrue(ok, error)
        self.assertIn(ssh_mail_hlp.TXT_MENU3_TITLE_05, output.getvalue())

    def test_ssh_imported_public_key_hides_private_and_mail_actions(self):
        screen = ssh_key_menu.menu_user_key_edit()
        selected_user = SimpleNamespace(userName="alice", refresh=lambda: None)
        selected_key = SimpleNamespace(
            userName="alice",
            fileName="imported",
            included=True,
            check=lambda: None,
        )
        screen._mData = SimpleNamespace(
            selectedUser=selected_user,
            selectedKey=selected_key,
        )
        with patch.object(
            ssh_key_menu.ssh_key_bundle,
            "read_managed_key_pair",
            return_value=(True, (PUBLIC_KEY, ""), None),
        ):
            screen.onShowMenu()
        choices = {
            item.choice
            for item in screen.menu
            if item is not None and getattr(item, "choice", None)
        }
        self.assertIn("pub", choices)
        self.assertNotIn("private", choices)
        self.assertNotIn("mail", choices)

    def test_ssh_managed_pair_shows_public_private_and_mail_actions(self):
        screen = ssh_key_menu.menu_user_key_edit()
        selected_user = SimpleNamespace(userName="alice", refresh=lambda: None)
        selected_key = SimpleNamespace(
            userName="alice",
            fileName="generated",
            included=True,
            check=lambda: None,
        )
        screen._mData = SimpleNamespace(
            selectedUser=selected_user,
            selectedKey=selected_key,
        )
        with patch.object(
            ssh_key_menu.ssh_key_bundle,
            "read_managed_key_pair",
            return_value=(True, (PUBLIC_KEY, PRIVATE_KEY), None),
        ):
            screen.onShowMenu()
        choices = {
            item.choice
            for item in screen.menu
            if item is not None and getattr(item, "choice", None)
        }
        self.assertIn("pub", choices)
        self.assertIn("private", choices)
        self.assertIn("mail", choices)

    def test_sftp_prints_generation_before_shared_send(self):
        cfg = {
            "adminMail": "admin@example.test",
            "users": [{"sftpuser": "alice", "sftpcerts": []}],
        }
        output = io.StringIO()
        with patch.object(
            sftp_hlp,
            "get_printable_keys",
            return_value=(True, (PUBLIC_KEY, PRIVATE_KEY)),
        ), patch.object(
            sftp_hlp,
            "build_key_mail_payload",
            return_value=("subject", "text", "html", []),
        ), patch.object(
            sftp_hlp.mail_hlp,
            "send_mail",
            return_value=(True, None),
        ), redirect_stdout(output):
            ok, error = sftp_hlp.send_key_by_mail(cfg, "alice", "stored-key")

        self.assertTrue(ok, error)
        self.assertIn(sftp_hlp.TXT_SFTP_HLP_MAIL_GENERATING, output.getvalue())

    def test_managed_key_menu_keeps_read_actions_and_locks_mutations(self):
        screen = ssh_key_menu.menu_user_key_edit()
        selected_user = SimpleNamespace(userName="alice", refresh=lambda: None)
        selected_key = SimpleNamespace(
            fileName="id_ed25519",
            included=True,
            check=lambda: None,
        )
        screen._mData = SimpleNamespace(
            selectedUser=selected_user,
            selectedKey=selected_key,
        )
        control = SimpleNamespace(
            mode="TEMPLATE-SYNC",
            profile_key="admins",
            revision=4,
            field_locked=lambda field: True,
        )
        with (
            patch.object(
                ssh_key_menu.ssh_key_bundle,
                "read_managed_key_pair",
                return_value=(True, (PUBLIC_KEY, PRIVATE_KEY), None),
            ),
            patch.object(
                ssh_key_menu,
                "managed_profile_control",
                return_value=control,
            ),
        ):
            screen.onShowMenu()

        self.assertTrue(self._menu_item(screen.menu, "pub").enabled)
        self.assertTrue(self._menu_item(screen.menu, "private").enabled)
        self.assertFalse(self._menu_item(screen.menu, "rem").enabled)
        self.assertFalse(self._menu_item(screen.menu, "del").enabled)



if __name__ == "__main__":
    unittest.main()
