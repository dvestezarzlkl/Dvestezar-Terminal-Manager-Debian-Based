"""Verify the instance table binds choices to the correct Node-RED accounts."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.term import en_color, text_color, text_remove_terminal_ASCII_ESC
from libs.app.menus.app_20_node_red import menu_sel_node_instance as app


class NodeRedInstanceMenuTests(unittest.TestCase):
    def test_table_keeps_choice_state_port_and_export_bound_to_each_user(self) -> None:
        running = Mock()
        running.status.return_value = object()
        running.fullStatus.return_value = "running, enabled"
        running.running.return_value = True
        stopped = Mock()
        stopped.status.return_value = object()
        stopped.fullStatus.return_value = "stopped, disabled"
        stopped.running.return_value = False
        instances = {
            "node_a": SimpleNamespace(port=1880, service=running, title="Node A", system_user="node_a"),
            "node_b": SimpleNamespace(port=21880, service=stopped, title="Node B", system_user="node_b"),
        }
        subject = app.menuEdit_select_nodeInstance()
        subject.sslStatus = 2
        with patch.object(subject, "_setAppHeader"), patch.object(
            app, "getSysUsers", return_value=[(3, "node_a"), (7, "node_b")],
        ), patch.object(app, "cfg_data", side_effect=instances.__getitem__), patch.object(
            app, "ports",
        ) as ports, patch.object(app, "createPortInUseJson") as export:
            subject.onShowMenu()

        ports.assert_called_once_with([1880, 21880])
        export.assert_called_once_with([[1880, "node_a", "running, enabled"],
                                       [21880, "node_b", "stopped, disabled"]], 2)
        running.fullStatus.assert_called_once_with(status=running.status.return_value)
        stopped.fullStatus.assert_called_once_with(status=stopped.status.return_value)
        rows = {item.choice: item for item in subject.menu if item.choice in ("3", "7")}
        self.assertEqual({choice: item.data for choice, item in rows.items()}, {"3": "node_a", "7": "node_b"})
        self.assertTrue(all(isinstance(item.onSelect, app.menuEdit_edit_nodeInstance) for item in rows.values()))
        self.assertIn(text_color("Node A", en_color.BRIGHT_GREEN), rows["3"].label)
        self.assertIn(text_color("Node B", en_color.BRIGHT_BLACK), rows["7"].label)
        for choice, expected_state, expected_port in (("3", "running, enabled", "1880"), ("7", "stopped, disabled", "21880")):
            cells = text_remove_terminal_ASCII_ESC(rows[choice].label).split("|")
            self.assertEqual(cells[2].strip(), expected_state)
            self.assertEqual(cells[3].strip(), expected_port)
