"""Start records must be distinct and never include arbitrary arguments."""
import os
import unittest
from unittest.mock import patch

from libs.app.runtime_log import start_record


class RuntimeLogTests(unittest.TestCase):
    def test_start_record_is_bounded_to_supplied_fields(self):
        with patch("sys.argv", ["sys_apps", "secret-sentinel"]), patch("os.getpid", return_value=123):
            record = start_record("2.26.11", "scheduler-tick")
        self.assertEqual(record, "***** Start SysApps version=2.26.11 mode=scheduler-tick source=unknown pid=123 *****")
        self.assertNotIn("secret-sentinel", record)
