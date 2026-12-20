import os
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


@unittest.skipIf(os.name == "nt", "JBLibs terminal runtime is POSIX-only")
class SharedControlsTests(unittest.TestCase):
    def test_checkbox_toggle_clear_save_and_escape(self):
        from libs.JBLibs import input as checkbox

        calls = []

        def fake_select(message, options, *args, **kwargs):
            calls.append([item.label for item in options])
            index = [0, -1, 1, -2][len(calls) - 1]
            return SimpleNamespace(item=options[index])

        items = [checkbox.select_item("One", data="one"), checkbox.select_item("Two", data="two")]
        labels = {"title": "Checkboxes", "save_label": "Save", "clear_label": "Clear"}
        with patch.object(checkbox, "select", side_effect=fake_select):
            result = checkbox.select_check("Choose", items, (), **labels)
        self.assertEqual(result.selected, ("two",))
        self.assertIn("[x] One", calls[1])
        self.assertIn("[ ] One", calls[2])
        with patch.object(checkbox, "select", return_value=SimpleNamespace(item=None)):
            self.assertIsNone(checkbox.select_check("Choose", items, ("one",), **labels))

    def test_shared_service_restart_requires_changed_pid(self):
        from libs.JBLibs.systemdService import ServiceAction, run_service_action

        service = Mock()
        service.status.side_effect = [SimpleNamespace(MainPID=10), SimpleNamespace(MainPID=11)]
        service.running.return_value = True
        self.assertTrue(run_service_action(service, ServiceAction.RESTART))
        service.restart.assert_called_once_with()
        service.status.side_effect = [SimpleNamespace(MainPID=11), SimpleNamespace(MainPID=11)]
        self.assertFalse(run_service_action(service, ServiceAction.RESTART))
