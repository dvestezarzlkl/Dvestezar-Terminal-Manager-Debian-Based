from __future__ import annotations

import string
import unittest
from unittest.mock import patch

from libs.app.menus import menuBoss
from libs.JBLibs.c_menu import c_menu_item


class HomeMenuShortcutTests(unittest.TestCase):
    def test_discovered_apps_do_not_take_reserved_home_choices(self) -> None:
        for app_count in (9, 29):
            with self.subTest(app_count=app_count):
                apps = [
                    c_menu_item(f"Application {index + 1}", initial_choice)
                    for index, initial_choice in enumerate((*string.ascii_lowercase, "1", "2", "3")[:app_count])
                ]
                root = menuBoss.menuBoss()
                with (
                    patch.object(menuBoss, "_items_", apps),
                    patch.object(menuBoss.cfg, "HUB_ENABLED", False),
                ):
                    root.onEnterMenu()

                self.assertIsNone(root.checkItemChoice([*root.menu, root.choiceQuit]))
                system_info = next(item for item in root.menu if item is not None and item.onSelect == root.showSystemInfo)
                self.assertEqual(system_info.choice, "i")
                self.assertEqual([app.choice for app in apps[:8]], list("abcdefgh"))
                self.assertEqual(apps[8].choice, "j")
                if app_count > len(string.ascii_lowercase):
                    self.assertTrue(apps[-1].choice.isdecimal())
