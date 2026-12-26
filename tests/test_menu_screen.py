from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app import menu_screen as screen, runtime_lock as lock


class MenuScreenTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path("/run/jb-sysapps-screen-1000-1000")
        self.owner = lock.RuntimeLockOwner(
            lock.ProcessIdentity(
                123, 456, 111, 0, "root", "python venv_run.py", "/dev/pts/2", "screen", 10.0,
            ),
            operation="php.install",
            operation_heartbeat_at=datetime.now(timezone.utc).isoformat(),
            metadata_valid=True,
        )
        self.session = screen.ScreenTarget("111.sysapps", False, 42)

    def test_only_plain_interactive_entry_points(self) -> None:
        with (
            patch.dict(os.environ, {"TERM": "xterm"}, clear=True),
            patch("os.getuid", return_value=0), patch("os.geteuid", return_value=0),
            patch.object(sys.stdin, "isatty", return_value=True),
            patch.object(sys.stdout, "isatty", return_value=True) as output,
        ):
            self.assertTrue(screen.plain_terminal([]))
            self.assertTrue(screen.plain_terminal(["--local-settings"]))
            for arg in ("--version", "--help", "--update", "--scheduler-tick", "--scheduler-verify",
                        "ssh-ack", "ufw", "--hub-sync", "--break-glass-expire", "--sftp-cifs-reconcile",
                        "desired-state", "unknown"):
                self.assertFalse(screen.plain_terminal([arg]), arg)
            for env in ({"STY": "222.external"}, {"TMUX": "external"}, {"TERM": "dumb"}):
                with patch.dict(os.environ, env):
                    self.assertFalse(screen.plain_terminal([]))
            output.return_value = False
            self.assertFalse(screen.plain_terminal([]))

    def test_operator_namespace_and_private_permissions(self) -> None:
        with patch.object(Path, "read_text", return_value="1000"), patch.dict(os.environ, SUDO_UID="1000"):
            self.assertEqual(screen._private_directory(), self.directory)
            os.environ["SUDO_UID"] = "1001"
            self.assertNotEqual(screen._private_directory(), self.directory)
        for mode, uid, allowed in ((stat.S_IFDIR | 0o700, 0, True), (stat.S_IFDIR | 0o755, 0, False),
                                   (stat.S_IFDIR | 0o700, 1000, False), (stat.S_IFLNK | 0o700, 0, False)):
            with patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=mode, st_uid=uid)):
                self.assertEqual(screen._trusted_directory(self.directory), allowed)

    def test_launcher_preserves_override_and_ignores_foreign_socket_dir(self) -> None:
        with (
            patch.dict(os.environ, SCREENDIR="/tmp/other", SCREENRC="/tmp/rc"),
            patch.object(screen, "plain_terminal", return_value=True),
            patch.object(screen, "_private_directory", return_value=self.directory),
            patch.object(Path, "mkdir"), patch.object(os, "access", return_value=True) as access,
            patch.object(screen, "_trusted_directory", return_value=True) as trusted,
            patch.object(os, "execve") as run,
        ):
            screen.launch(["--local-settings"])
            binary, argv, env = run.call_args.args
            self.assertEqual(binary, Path("/usr/bin/screen"))
            self.assertEqual(argv[-3:], [sys.executable, str(screen._RUNNER), "--local-settings"])
            self.assertEqual(env["SCREENDIR"], str(self.directory))
            self.assertEqual(env["SCREENRC"], str(screen._RC))
            self.assertEqual(env["SYSSCREENRC"], "/dev/null")
            run.reset_mock()
            trusted.return_value = False
            screen.launch([])
            trusted.return_value = True
            access.return_value = False
            screen.launch([])
            run.assert_not_called()

    def test_target_requires_matching_parent_command_socket_and_holder(self) -> None:
        command = b"\0".join([os.fsencode(sys.executable), os.fsencode(screen._RUNNER), b""])
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_ino=42)
        with (
            patch.object(screen, "_private_directory", return_value=self.directory),
            patch.object(screen, "_trusted_directory", return_value=True),
            patch.object(Path, "is_file", return_value=True),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=0)),
            patch.object(Path, "samefile", return_value=True) as parent,
            patch.object(Path, "read_bytes", return_value=command) as argv,
            patch.object(Path, "lstat", return_value=sock, autospec=True) as socket,
            patch.object(screen, "owner_still_matches", return_value=True) as holder,
        ):
            def current() -> screen.ScreenTarget | None:
                return screen.target(self.owner, lock.LOCK_PATH)

            self.assertEqual(current(), self.session)
            socket.assert_called_with(self.directory / "111.sysapps")
            sock.st_mode = stat.S_IFSOCK | 0o700
            self.assertEqual(current(), replace(self.session, attached=True))
            for invalid in (stat.S_IFSOCK | 0o777, stat.S_IFLNK | 0o600, stat.S_IFREG | 0o600):
                sock.st_mode = invalid
                self.assertIsNone(current())
            sock.st_mode = stat.S_IFSOCK | 0o600
            sock.st_uid = 1000
            self.assertIsNone(current())
            sock.st_uid = 0
            parent.return_value = False
            self.assertIsNone(current())
            parent.side_effect = [True, False]
            self.assertIsNone(current())
            parent.side_effect = None
            parent.return_value = True
            argv.return_value = command.replace(os.fsencode(sys.executable), b"/opt/venv310/bin/python")
            self.assertEqual(current(), self.session)
            argv.return_value = command + b"--scheduler-tick\0"
            self.assertIsNone(current())
            argv.return_value = command.replace(b"venv_run.py", b"else/venv_run.py")
            self.assertIsNone(current())
            argv.return_value = command
            holder.return_value = False
            self.assertIsNone(current())
            socket.side_effect = FileNotFoundError()
            self.assertIsNone(current())

    def test_recheck_before_attach_never_forces_detach_or_starts_a_shell(self) -> None:
        with (
            patch.object(screen, "target") as check,
            patch.object(screen, "_private_directory", return_value=self.directory),
            patch.object(screen, "_exec_screen") as run,
        ):
            for changed in (None, replace(self.session, inode=77), replace(self.session, attached=True)):
                check.return_value = changed
                screen.attach(self.owner, lock.LOCK_PATH, self.session)
                run.assert_not_called()
            for attached, option in ((False, "-r"), (True, "-x")):
                check.return_value = replace(self.session, attached=attached)
                screen.attach(self.owner, lock.LOCK_PATH, check.return_value)
                run.assert_called_once_with(self.directory, "-p", "0", option, "111.sysapps")
                run.reset_mock()

    def test_recovery_allows_join_during_work_but_not_for_scheduler(self) -> None:
        with (
            patch.object(lock, "try_acquire_interactive_lock", return_value=(None, self.owner)) as attempt,
            patch.object(lock, "owner_still_matches", return_value=True),
            patch.object(screen, "target", return_value=self.session) as target,
            patch.object(screen, "attach") as attach,
            patch("libs.JBLibs.input.select") as choose,
            patch("os.kill") as kill,
        ):
            choose.return_value = SimpleNamespace(item=SimpleNamespace(data="attach"))
            self.assertIsNone(lock.acquire_interactive_lock_with_recovery(allow_attach=True))
            self.assertEqual([i.data for i in choose.call_args.args[1]], ["attach", "wait"])
            attach.assert_called_once_with(self.owner, lock.LOCK_PATH, self.session)
            choose.return_value = SimpleNamespace(item=None)
            target.reset_mock()
            attempt.return_value = (None, replace(self.owner, operation="sysapps.scheduled-update"))
            self.assertIsNone(lock.acquire_interactive_lock_with_recovery(allow_attach=True))
            self.assertEqual([i.data for i in choose.call_args.args[1]], ["wait"])
            target.assert_not_called()
            kill.assert_not_called()
