"""Monitoring timer activation, ownership, validation and rollback semantics."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

from libs.app.monitoring import service


class MonitoringServiceTests(TestCase):
    def test_units_use_fixed_headless_cli_and_one_minute_timer(self) -> None:
        unit, timer = service.unit_contents(Path("/opt/sys_apps"))
        self.assertIn('WorkingDirectory=/opt/sys_apps\n', unit)
        self.assertNotIn('WorkingDirectory="', unit)
        self.assertIn(' -m libs.app.cli status --write-cache\n', unit)
        self.assertNotIn("--hub-sync", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("OnCalendar=*-*-* *:*:00", timer)
        self.assertIn("TimeoutStartSec=40s", unit)

    def test_setup_without_local_install_does_not_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, \
             patch.object(service, "UNIT_DIR", Path(temporary)), patch.object(service, "enable") as enable:
            service.sync_install()
            enable.assert_not_called()

    @skipUnless(os.name == "posix" and os.geteuid() == 0, "managed units need POSIX root")
    def test_failed_activation_restores_files_and_timer(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / (service.UNIT + ".service")
            previous = service.MARKER.encode() + b"old content\n"
            path.write_bytes(previous)
            path.chmod(0o644)
            unit = Mock()
            timer = Mock()
            timer.enabled.return_value = False
            timer.running.return_value = False
            timer.enable.return_value = False
            with patch.object(service.subprocess, "run", return_value=Mock(returncode=0)), \
                 patch.object(service, "c_service", return_value=unit), \
                 patch.object(service, "c_timer", return_value=timer), self.assertRaises(RuntimeError):
                service.enable(unit_dir=directory)
            self.assertEqual(path.read_bytes(), previous)
            self.assertFalse((directory / (service.UNIT + ".timer")).exists())
            timer.stop.assert_called_once()
            timer.disable.assert_called_once()

    @skipUnless(os.name == "posix" and os.geteuid() == 0, "managed units need POSIX root")
    def test_invalid_units_and_unmanaged_files_are_rejected_before_enable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch.object(service.subprocess, "run", return_value=Mock(returncode=1)), \
                 patch.object(service, "c_timer") as timer, self.assertRaises(RuntimeError):
                service.enable(unit_dir=directory)
            timer.assert_not_called()
            self.assertEqual(list(directory.iterdir()), [])
            path = directory / (service.UNIT + ".service")
            path.write_text("unmanaged")
            with self.assertRaises(ValueError):
                service.enable(unit_dir=directory)
            self.assertEqual(path.read_text(), "unmanaged")

    def test_disable_stops_timer_without_stopping_a_running_snapshot_service(self) -> None:
        timer = Mock(ok=True)
        timer.running.return_value = False
        timer.enabled.return_value = False
        with patch.object(service, "c_timer", return_value=timer), patch.object(service, "c_service") as unit:
            service.disable()
        timer.stop.assert_called_once()
        timer.disable.assert_called_once()
        unit.assert_not_called()
