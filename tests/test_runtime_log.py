"""Start records must be distinct and never include arbitrary arguments."""
import os
import unittest
from unittest.mock import patch

from libs.app.runtime_log import start_record, runtime_source


class RuntimeLogTests(unittest.TestCase):
    def test_start_record_is_bounded_to_supplied_fields(self):
        with patch("sys.argv", ["sys_apps", "secret-sentinel"]), patch("os.getpid", return_value=123), patch("libs.app.runtime_log.runtime_source", return_value="unknown"):
            record = start_record("2.26.11", "scheduler-tick")
        self.assertEqual(record, "***** Start SysApps version=2.26.11 mode=scheduler-tick source=unknown pid=123 *****")
        self.assertNotIn("secret-sentinel", record)

    def test_source_uses_cgroup_or_terminal_not_environment(self):
        with patch("pathlib.Path.read_text", return_value="0::/system.slice/jb-sysapps-hub.service\n"), patch("os.isatty", return_value=False):
            self.assertEqual(runtime_source(), "systemd")
        with patch("pathlib.Path.read_text", return_value="0::/user.slice/session.scope\n"), patch("os.isatty", return_value=True):
            self.assertEqual(runtime_source(), "terminal")
        with patch("pathlib.Path.read_text", side_effect=OSError()), patch("os.isatty", return_value=False), patch.dict(os.environ, {"INVOCATION_ID": "untrusted"}):
            self.assertEqual(runtime_source(), "unknown")
