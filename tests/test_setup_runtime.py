"""Verify the installation contract without touching a host Python or service."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from libs.app import scheduled_runtime as runtime
from libs.app import setup_runtime as setup
from libs.app.runtime_lock import _is_sys_apps_identity


class PhysicalRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.live = self.root / "venv310"
        self.target = self.root / ".git" / "sysapps-runtime-old" / "venv"
        # CI runs unprivileged. Restrict the ownership fixture to this private tree.
        lstat = Path.lstat

        def metadata(path: Path) -> os.stat_result:
            info = lstat(path)
            if path == self.root or self.root in path.parents:
                data = list(info)
                data[4] = 0
                return os.stat_result(data)
            return info

        mock_stat = patch.object(Path, "lstat", metadata)
        mock_stat.start()
        self.addCleanup(mock_stat.stop)

    def existing(self, legacy: bool) -> None:
        directory = self.target if legacy else self.live
        directory.mkdir(parents=True, mode=0o700)
        (directory / "pyvenv.cfg").write_text("home = /usr/bin\n")
        if legacy:
            self.live.symlink_to(directory)

    def test_physical_activation_and_cleanup(self) -> None:
        for kind in ("empty", "real", "legacy"):
            with self.subTest(kind=kind):
                if kind != "empty":
                    self.existing(kind == "legacy")
                rt = runtime.ScheduledRuntime(self.root)
                self.assertEqual(rt.area.parent, self.root)
                rt.replace_venv = True
                with patch.object(rt, "_seed") as seed, patch.object(rt, "_install_pins"):
                    rt.activate()
                    seed.assert_called_once_with(self.live)
                self.assertEqual(rt.python, self.live / "bin/python")
                self.assertTrue(self.live.is_dir())
                self.assertFalse(self.live.is_symlink())
                rt.retain_runtime()
                self.assertFalse(rt.area.exists())
                self.assertEqual(self.target.is_dir(), kind == "legacy")
                self.live.rmdir()

    def test_failed_install_restores_exact_original(self) -> None:
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                self.existing(legacy)
                before = self.live.lstat()
                rt = runtime.ScheduledRuntime(self.root)
                rt.replace_venv = True
                with patch.object(rt, "_seed", side_effect=runtime.ScheduledRuntimeError), self.assertRaises(
                    runtime.ScheduledRuntimeError
                ):
                    rt.activate()
                rt.restore()
                rt.discard()
                self.assertTrue(os.path.samestat(before, self.live.lstat()))
                self.assertTrue((self.live / "pyvenv.cfg").is_file())
                self.live.rename(self.root / f"restored-{legacy}")

    def test_unknown_link_or_non_venv_never_replaced(self) -> None:
        self.live.symlink_to(self.root)
        with self.assertRaises(runtime.ScheduledRuntimeError):
            runtime.ScheduledRuntime(self.root)
        self.live.unlink()
        self.live.mkdir()
        with self.assertRaises(OSError):
            runtime.ScheduledRuntime(self.root)
        self.assertFalse(list(self.root.glob(".sysapps-runtime-*")))

    def test_unrelated_replacement_prevents_rollback(self) -> None:
        self.existing(False)
        rt = runtime.ScheduledRuntime(self.root)
        rt.replace_venv = True
        with patch.object(rt, "_seed"), patch.object(rt, "_install_pins"):
            rt.activate()
        self.live.rename(self.root / "aside")
        self.live.mkdir()
        with self.assertRaises(runtime.ScheduledRuntimeError):
            rt.restore()
        self.assertTrue(rt.previous.is_dir())
        self.assertTrue(self.live.is_dir())

    def test_changed_directory_prevents_activation(self) -> None:
        self.existing(False)
        rt = runtime.ScheduledRuntime(self.root)
        rt.replace_venv = True
        self.live.rename(self.root / "aside")
        self.existing(False)
        with self.assertRaisesRegex(runtime.ScheduledRuntimeError, "changed"):
            rt.activate()
        self.assertFalse(rt.previous.exists())

    def test_seed_refuses_ambiguous_or_untrusted_wheels(self) -> None:
        wheel = self.root / "pip-24.0-py3-none-any.whl"
        wheel.touch(mode=0o644)
        self.assertEqual(runtime._pip_wheel(self.root), wheel)
        wheel.chmod(0o666)
        with self.assertRaises(runtime.ScheduledRuntimeError):
            runtime._pip_wheel(self.root)
        wheel.chmod(0o644)
        (self.root / "pip-25.3-py3-none-any.whl").symlink_to(wheel)
        with self.assertRaises(runtime.ScheduledRuntimeError):
            runtime._pip_wheel(self.root)
        wheel.unlink()
        with self.assertRaises(runtime.ScheduledRuntimeError):
            runtime._pip_wheel(self.root)

    def test_foreign_lock_refused(self) -> None:
        with patch.object(setup, "try_acquire_interactive_lock", return_value=(None, None)):
            with self.assertRaises(runtime.ScheduledRuntimeError), setup.setup_locks():
                self.fail("Foreign process acquired the transaction")

    def test_exact_cli_in_an_installation_named_app(self) -> None:
        command = "/opt/app/venv310/bin/python -m libs.app.cli --update"
        self.assertTrue(_is_sys_apps_identity(SimpleNamespace(command=command)))
        self.assertFalse(_is_sys_apps_identity(SimpleNamespace(command=command + "-other")))

    def test_uart_log_uses_application_directory(self) -> None:
        from libs.app.menus.app_35_uart import uart_loopback
        directory = self.root / "configured-logs"
        with patch.object(uart_loopback.cfg, "LOG_DIR", str(directory)):
            self.assertEqual(uart_loopback._log_path().parent, directory)
        self.assertTrue(directory.is_dir())
