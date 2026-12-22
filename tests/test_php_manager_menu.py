"""Import and registration checks for the visible PHP Manager menu."""

import os
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


class PHPManagerMenuTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_menu_contract_is_discoverable_and_read_only(self):
        menu_path = Path(__file__).parents[1] / "libs" / "app" / "menus" / "app_45_php_manager" / "menu.py"
        tree = ast.parse(menu_path.read_text(encoding="utf-8"))
        module_names = set()
        for node in tree.body:
            target = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
            elif isinstance(node, ast.AnnAssign):
                target = node.target
            if isinstance(target, ast.Name):
                module_names.add(target.id)
        self.assertIn("_MENU_NAME_", module_names)
        from libs.app.menus.app_45_php_manager import menu as php_menu

        self.assertEqual(php_menu._MENU_NAME_, "PHP Manager")
        self.assertEqual(php_menu.menu._VERSION_, "0.5.0")
        with patch.object(php_menu, "discover_php", return_value={
            "installations": [{"version": "8.2.31", "sapi": "cli", "binary": "/usr/bin/php8.2"}],
            "services": [{"php_version": "8.2", "unit": "php8.2-fpm.service", "state": "active"}],
            "pools": [],
            "ispconfig": {"state": "confirmed-absent"},
        }) as discover, patch.object(php_menu, "print_processing_status") as status:
            instance = php_menu.menu()
            instance.onEnterMenu()
            instance.onShowMenu()
            discover.assert_called_once()
            instance.onShowMenu()
            instance._ensure_inventory()
            discover.assert_called_once()
            status.assert_called_once()
            instance.refresh_inventory(None)
            self.assertEqual(discover.call_count, 2)
        self.assertEqual(instance.inventory["ispconfig"]["state"], "confirmed-absent")
        series, heading, *actions = [item for item in instance.menu if item is not None]
        self.assertEqual(series.label.strip(), "PHP 8.2")
        series.onSelect._runSelItem = series
        series.onSelect.onEnterMenu()
        registration, cli, cgi, fpm, packages = series.onSelect.menu
        self.assertEqual(series.atRight, "8.2.31")
        self.assertEqual(packages.label.strip(), php_menu.TXT_PHP_PACKAGES_EXT)
        self.assertEqual(registration.atRight, php_menu.TXT_PHP_ISPCONFIG_ABSENT)
        cli.onSelect._runSelItem = cli
        cli.onSelect.onEnterMenu()
        self.assertEqual(cli.onSelect.menu[0].label.strip(), "/usr/bin/php8.2")
        self.assertEqual(cgi.atRight, php_menu.TXT_PHP_NOT_OBSERVED)
        fpm.onSelect._runSelItem = fpm
        fpm.onSelect.onEnterMenu()
        service_item = fpm.onSelect.menu[0]
        with patch.object(php_menu, "c_service") as service:
            service.return_value.status.return_value = SimpleNamespace(ActiveState="active", SubState="running")
            self.assertIn("active / running", service_item.onSelect(service_item).ok)
            service.assert_called_once_with("php8.2-fpm.service")
        self.assertIn(php_menu.TXT_PHP_REVIEW, heading.label)
        self.assertEqual(
            [(item.choice, item.label.strip()) for item in actions],
            [
                ("t", php_menu.TXT_PHP_TEMPLATES),
                ("b", php_menu.TXT_PHP_BUILD_DRAFT),
                ("j", php_menu.TXT_PHP_JSON),
                ("p", php_menu.TXT_PHP_BUILD_REQ),
                ("u", php_menu.TXT_PHP_CHECK_UPDATE),
                ("e", php_menu.TXT_PHP_EXPORT),
                ("r", php_menu.TXT_PHP_REFRESH),
            ],
        )


if __name__ == "__main__":
    unittest.main()
