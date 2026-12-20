"""Import and registration checks for the visible PHP Manager menu."""

import os
import ast
from pathlib import Path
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
        self.assertEqual(php_menu.menu._VERSION_, "0.1.1")
        with patch.object(php_menu, "discover_php", return_value={
            "installations": [],
            "services": [],
            "pools": [],
            "ispconfig": {"state": "confirmed-absent"},
        }) as discover, patch.object(php_menu, "print_processing_status") as status:
            instance = php_menu.menu()
            instance.onEnterMenu()
            instance.onShowMenu()
            discover.assert_not_called()
            self.assertIsNone(instance.inventory)
            instance._ensure_inventory()
            instance.onShowMenu()
            instance._ensure_inventory()
            discover.assert_called_once()
            status.assert_called_once()
            instance.refresh_inventory(None)
            self.assertEqual(discover.call_count, 2)
        self.assertEqual(instance.inventory["ispconfig"]["state"], "confirmed-absent")
        heading, *actions = [item for item in instance.menu if item is not None]
        self.assertIn("Read-only review", heading.label)
        self.assertEqual(
            [(item.choice, item.label.strip()) for item in actions],
            [
                ("j", "Show inventory JSON"),
                ("p", "Build dependency plan"),
                ("e", "Build ISPConfig export"),
                ("r", "Refresh inventory"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
