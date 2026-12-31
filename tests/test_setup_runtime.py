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

    def test_legacy_offline_payload_requires_matching_pins_and_interpreter(self) -> None:
        self.existing(True)
        rt = runtime.ScheduledRuntime(self.root)
        binary = Path("/usr/bin/python3.12")
        (self.target.parent / "requirements.txt").write_text("pkg==1\n")
        with patch.object(rt, "usable_python", return_value=binary), patch.object(rt, "_require") as run:
            with self.assertRaises(runtime.ScheduledRuntimeError):
                rt.prepare_legacy_payload("pkg==2\n", binary)
            with self.assertRaises(runtime.ScheduledRuntimeError):
                rt.prepare_legacy_payload("pkg==1\n", Path("/usr/bin/python3.10"))
            run.assert_not_called()
            rt.env["PIP_FIND_LINKS"] = "/no-index-during-activation"
            rt.prepare_legacy_payload("pkg==1\n", binary)
            self.assertNotIn("PIP_FIND_LINKS", rt.env)
            self.assertEqual(rt.env["PIP_NO_INDEX"], "1")
            run.assert_called_once()
            self.assertEqual(run.call_args.args[-1], "pkg==1")
        self.assertTrue(self.live.is_symlink())

    def test_legacy_launchers_bound_to_the_new_venv_or_rejected(self) -> None:
        self.existing(True)
        rt = runtime.ScheduledRuntime(self.root)
        rt.binary = Path("/usr/bin/python3.12")
        rt.python = self.live / "bin/python"
        self.live.unlink()
        for root in (self.live, self.target):
            (root / "bin").mkdir(parents=True)
            (root / "lib/python3.12/site-packages").mkdir(parents=True)
        launcher = self.target / "bin/pip"
        launcher.write_text("#!/tmp/unrelated\n")
        with patch.object(rt, "_require"), patch.object(rt, "verify_dependencies", return_value=True):
            with self.assertRaises(runtime.ScheduledRuntimeError):
                rt._install_legacy_payload(self.target)
            launcher.write_text(f"#!{self.target}/bin/python\npass\n")
            rt._install_legacy_payload(self.target)
        self.assertEqual((self.live / "bin/pip").read_text(), f"#!{self.live}/bin/python\npass\n")
        self.assertEqual(launcher.read_text(), f"#!{self.target}/bin/python\npass\n")

    def test_foreign_lock_refused(self) -> None:
        with patch.object(setup, "try_acquire_interactive_lock", return_value=(None, None)):
            with self.assertRaises(runtime.ScheduledRuntimeError):
                setup.setup_locks(self.root, setup.PendingInstall(setup._DIRECT, "b" * 40, "2.26.22", 1))

    def test_only_exact_legacy_wrapper_can_link_verifier_to_lock_owner(self) -> None:
        pending = setup.PendingInstall(setup._DIRECT, "b" * 40, "2.26.22", 1)
        owner = SimpleNamespace(metadata_valid=True, identity=SimpleNamespace(pid=41, uid=0))
        expected = f"/bin/bash {self.root}/run.sh --scheduler-verify {pending.target_sha} {pending.version}"
        proc = SimpleNamespace(uid=0, ppid=41, command=expected, start_ticks=99)
        with (patch.object(setup, "try_acquire_interactive_lock", return_value=(None, owner)),
              patch.object(setup, "_scheduled_owner", return_value=True),
              patch.object(setup, "owner_still_matches", return_value=True) as matches,
              patch.object(setup, "_lock_path", return_value=self.root),
              patch.object(setup, "_flock_owner_pid", return_value=41) as hub,
              patch.object(os, "getppid", return_value=42) as parent,
              patch.object(setup, "inspect_process", return_value=proc),
              patch.object(os.path, "samefile", return_value=True) as bash,
              patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=0o100755, st_uid=0)) as meta):
            check = setup.setup_locks(self.root, pending)
            check()
            for attr, value in (("ppid", 40), ("start_ticks", 100), ("uid", 1),
                                ("command", expected + " --offline"), ("command", expected.replace("22", "23"))):
                with self.subTest(attr=attr, value=value), patch.object(proc, attr, value):
                    with self.assertRaises(runtime.ScheduledRuntimeError):
                        check()
            for mock, value in ((hub, 42), (matches, False), (bash, False),
                                (meta, SimpleNamespace(st_mode=0o100777, st_uid=0))):
                previous = mock.return_value
                mock.return_value = value
                with self.assertRaises(runtime.ScheduledRuntimeError):
                    check()
                mock.return_value = previous
                check()
            parent.return_value = 41
            setup.setup_locks(self.root, pending)()
            with self.assertRaises(runtime.ScheduledRuntimeError):
                check()

    def test_stage_refuses_foreign_sha_and_extra_data(self) -> None:
        self.existing(True)
        stage = self.target.parent
        (stage / "checkout/.git").mkdir(parents=True)
        (stage / "requirements.txt").touch()
        (stage / "previous").mkdir()
        with patch.object(setup, "_git", return_value=b"other"):
            with self.assertRaises(runtime.ScheduledRuntimeError):
                setup._current_stage(self.root, self.target, "target")
        (stage / "unknown").touch()
        with patch.object(setup, "_git", return_value=b"target"):
            with self.assertRaises(runtime.ScheduledRuntimeError):
                setup._current_stage(self.root, self.target, "target")
        self.assertTrue((stage / "unknown").exists())

    def test_bridge_checks_current_transaction_before_retiring_stage(self) -> None:
        self.existing(True)
        stage = self.target.parent
        (stage / "checkout/.git").mkdir(parents=True)
        (stage / "requirements.txt").touch()
        original = stage / "previous"
        original.mkdir()
        (original / "pyvenv.cfg").write_text("home = /usr/bin\n")
        inode = original.stat().st_ino
        pending = setup.PendingInstall(next(iter(setup._STAGED)), "b" * 40, "2.26.22", 1)
        with (patch.object(setup, "_git", return_value=pending.target_sha.encode()),
              patch.object(setup.os, "geteuid", return_value=0, create=True),
              patch.object(Path, "cwd", return_value=self.root),
              patch.object(setup, "load_pending", return_value=pending) as marker,
              patch.object(setup, "_requirements", return_value="pkg==1\n"),
              patch.object(setup, "_physical_check"),
              patch.object(setup, "setup_locks") as locks):
            for fault in ("offline", "lost-lock", "pending"):
                with self.subTest(fault=fault):
                    locks.return_value.side_effect = (runtime.ScheduledRuntimeError("busy")
                                                     if fault == "lost-lock" else None)
                    marker.side_effect = [pending, None] if fault == "pending" else None
                    with self.assertRaises(runtime.ScheduledRuntimeError):
                        setup.finish_legacy_install(self.root, pending, lambda: fault != "offline")
                    self.assertTrue(self.live.is_symlink())
                    self.assertEqual(self.live.resolve(), self.target)
                    self.assertEqual(original.stat().st_ino, inode)
                    self.assertFalse(list(self.root.glob(".sysapps-runtime-*")))
            marker.side_effect = None
            setup.finish_legacy_install(self.root, pending, lambda: not self.live.is_symlink())
        self.assertFalse(self.live.is_symlink())
        self.assertEqual(self.live.stat().st_ino, inode)
        self.assertFalse(stage.exists())
        self.assertFalse(list(self.root.glob(".sysapps-runtime-*")))

    def test_direct_upgrade_checks_pins_and_preserves_directory_on_failure(self) -> None:
        self.existing(False)
        inode = self.live.stat().st_ino
        with (patch.object(setup, "_requirements", return_value="pkg==1\n"),
              patch.object(runtime.ScheduledRuntime, "usable_python", return_value=Path("/bin/python3")),
              patch.object(runtime.ScheduledRuntime, "check_installed_pins",
                           side_effect=runtime.ScheduledRuntimeError("different version"))):
            with self.assertRaises(runtime.ScheduledRuntimeError):
                setup.verify_physical_install(self.root, "a" * 40)
        self.assertEqual(self.live.stat().st_ino, inode)
        self.assertFalse(list(self.root.glob(".sysapps-runtime-*")))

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
