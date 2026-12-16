from __future__ import annotations

from io import StringIO
import unittest

from libs.app.cli import CliAction, parse_cli_action, print_cli_help, print_cli_version


class CliBootstrapTests(unittest.TestCase):
    def test_supported_actions_and_aliases(self) -> None:
        self.assertIs(parse_cli_action(["-v"]), CliAction.VERSION)
        self.assertIs(parse_cli_action(["--version"]), CliAction.VERSION)
        self.assertIs(parse_cli_action(["-h"]), CliAction.HELP)
        self.assertIs(parse_cli_action(["--help"]), CliAction.HELP)
        self.assertIs(parse_cli_action(["--update"]), CliAction.UPDATE)
        self.assertIsNone(parse_cli_action([]))
        self.assertIsNone(parse_cli_action(["--help", "extra"]))

    def test_version_is_script_friendly(self) -> None:
        output = StringIO()
        print_cli_version("2.26.11-rc.3", stream=output)
        self.assertEqual(output.getvalue(), "sys_apps 2.26.11-rc.3\n")

    def test_help_lists_public_bootstrap_commands(self) -> None:
        output = StringIO()
        print_cli_help(stream=output)
        help_text = output.getvalue()
        self.assertIn("-v, --version", help_text)
        self.assertIn("-h, --help", help_text)
        self.assertIn("--update", help_text)

