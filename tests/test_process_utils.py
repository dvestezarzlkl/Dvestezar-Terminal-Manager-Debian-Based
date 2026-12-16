from __future__ import annotations

import subprocess
import unittest
from unittest.mock import Mock, patch

from libs.app import process_utils


class ProcessUtilsTests(unittest.TestCase):
    def test_run_bounded_returns_child_status(self):
        process = Mock()
        process.wait.return_value = 7
        with patch.object(process_utils.subprocess, "Popen", return_value=process) as popen:
            self.assertEqual(process_utils.run_bounded(["fixture"], timeout=3), 7)
        popen.assert_called_once()
        process.wait.assert_called_once_with(timeout=3)

    def test_timeout_reaps_process_group_before_propagating(self):
        process = Mock()
        process.wait.side_effect = subprocess.TimeoutExpired(["fixture"], 1)
        with patch.object(process_utils.subprocess, "Popen", return_value=process), patch.object(
            process_utils, "terminate_process_group"
        ) as terminate:
            with self.assertRaises(subprocess.TimeoutExpired):
                process_utils.run_bounded(["fixture"], timeout=1)
        terminate.assert_called_once_with(process)


if __name__ == "__main__":
    unittest.main()
