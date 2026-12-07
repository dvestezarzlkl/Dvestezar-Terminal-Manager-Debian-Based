from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.app import runtime_lock


class RuntimeLockTests(unittest.TestCase):
    def tearDown(self):
        lock = runtime_lock._active_lock
        if lock is not None:
            lock.close()

    def test_lock_metadata_identifies_owner_and_operation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sysapps.lock"
            lock, owner = runtime_lock.try_acquire_interactive_lock(path)
            self.assertIsNotNone(lock)
            self.assertIsNone(owner)

            inspected = runtime_lock.inspect_lock_owner(path)
            self.assertIsNotNone(inspected)
            self.assertEqual(inspected.identity.pid, lock.identity.pid)
            self.assertTrue(inspected.metadata_valid)
            self.assertEqual(inspected.operation, "")

            with lock.operation_scope("firewall.apply"):
                busy = runtime_lock.inspect_lock_owner(path)
                self.assertEqual(busy.operation, "firewall.apply")
                self.assertTrue(busy.operation_recent)
                self.assertIsNotNone(busy.heartbeat_age_seconds)

            idle = runtime_lock.inspect_lock_owner(path)
            self.assertEqual(idle.operation, "")
            lock.close()
            self.assertIsNone(runtime_lock.inspect_lock_owner(path))

    def test_recent_operation_is_based_on_heartbeat_not_total_runtime(self):
        identity = runtime_lock.ProcessIdentity(
            pid=123,
            start_ticks=456,
            ppid=1,
            uid=0,
            user="root",
            command="python3 venv_run.py",
            tty="/dev/pts/1",
            session="ssh",
            age_seconds=7200,
        )
        now = datetime.now(timezone.utc)
        owner = runtime_lock.RuntimeLockOwner(
            identity=identity,
            operation="firewall.apply",
            operation_started_at=(now - timedelta(hours=1)).isoformat(),
            operation_heartbeat_at=(now - timedelta(seconds=20)).isoformat(),
            metadata_valid=True,
        )
        self.assertTrue(owner.operation_recent)

        stale = runtime_lock.RuntimeLockOwner(
            identity=identity,
            operation="firewall.apply",
            operation_started_at=(now - timedelta(hours=1)).isoformat(),
            operation_heartbeat_at=(now - timedelta(minutes=6)).isoformat(),
            metadata_valid=True,
        )
        self.assertFalse(stale.operation_recent)

    def test_recovery_ui_uses_standard_select_not_manual_getkey(self):
        source = (Path(__file__).resolve().parents[1] / "libs/app/runtime_lock.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("select(", source)
        self.assertIn("select_item(", source)
        self.assertIn("confirm(", source)
        self.assertNotIn("getKey(", source)

    def test_recent_heartbeat_hides_recovery_signals_from_select(self):
        now = datetime.now(timezone.utc)
        owner = runtime_lock.RuntimeLockOwner(
            identity=runtime_lock.ProcessIdentity(
                pid=123,
                start_ticks=456,
                ppid=1,
                uid=0,
                user="root",
                command="python3 venv_run.py",
                tty="/dev/pts/1",
                session="ssh",
                age_seconds=120,
            ),
            operation="firewall.apply",
            operation_started_at=(now - timedelta(minutes=2)).isoformat(),
            operation_heartbeat_at=(now - timedelta(seconds=5)).isoformat(),
            metadata_valid=True,
        )
        with (
            patch.object(runtime_lock, "try_acquire_interactive_lock", return_value=(None, owner)),
            patch.object(runtime_lock, "owner_still_matches", return_value=True),
            patch("libs.JBLibs.input.select") as select,
        ):
            select.return_value = SimpleNamespace(item=None)
            self.assertIsNone(runtime_lock.acquire_interactive_lock_with_recovery(Path("/tmp/test.lock")))

        choices = select.call_args.args[1]
        self.assertEqual([item.data for item in choices], ["wait"])

    def test_recent_legacy_owner_without_metadata_hides_kill_actions(self):
        owner = runtime_lock.RuntimeLockOwner(
            identity=runtime_lock.ProcessIdentity(
                pid=123,
                start_ticks=456,
                ppid=1,
                uid=0,
                user="root",
                command="python3 venv_run.py",
                tty="/dev/pts/1",
                session="ssh",
                age_seconds=120,
            ),
            metadata_valid=False,
        )
        with (
            patch.object(runtime_lock, "try_acquire_interactive_lock", return_value=(None, owner)),
            patch.object(runtime_lock, "owner_still_matches", return_value=True),
            patch("libs.JBLibs.input.select") as select,
        ):
            select.return_value = SimpleNamespace(item=None)
            self.assertIsNone(runtime_lock.acquire_interactive_lock_with_recovery(Path("/tmp/test.lock")))

        choices = select.call_args.args[1]
        self.assertEqual([item.data for item in choices], ["wait"])

    def test_stale_heartbeat_offers_soft_and_force_recovery(self):
        now = datetime.now(timezone.utc)
        owner = runtime_lock.RuntimeLockOwner(
            identity=runtime_lock.ProcessIdentity(
                pid=123,
                start_ticks=456,
                ppid=1,
                uid=0,
                user="root",
                command="python3 venv_run.py",
                tty="/dev/pts/1",
                session="ssh",
                age_seconds=7200,
            ),
            operation="hub.sync",
            operation_started_at=(now - timedelta(minutes=10)).isoformat(),
            operation_heartbeat_at=(now - timedelta(minutes=6)).isoformat(),
            metadata_valid=True,
        )
        with (
            patch.object(runtime_lock, "try_acquire_interactive_lock", return_value=(None, owner)),
            patch.object(runtime_lock, "owner_still_matches", return_value=True),
            patch("libs.JBLibs.input.select") as select,
        ):
            select.return_value = SimpleNamespace(item=None)
            self.assertIsNone(runtime_lock.acquire_interactive_lock_with_recovery(Path("/tmp/test.lock")))

        choices = select.call_args.args[1]
        self.assertEqual(
            [item.data for item in choices],
            ["wait", "soft", "force"],
        )

    def test_second_acquire_reports_existing_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sysapps.lock"
            lock, _ = runtime_lock.try_acquire_interactive_lock(path)
            second, owner = runtime_lock.try_acquire_interactive_lock(path)
            self.assertIsNone(second)
            self.assertIsNotNone(owner)
            self.assertEqual(owner.identity.pid, lock.identity.pid)

    def test_terminate_rechecks_pid_start_identity_before_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sysapps.lock"
            lock, _ = runtime_lock.try_acquire_interactive_lock(path)
            owner = runtime_lock.inspect_lock_owner(path)
            self.assertIsNotNone(owner)

            with (
                patch.object(runtime_lock, "_is_sys_apps_identity", return_value=True),
                patch.object(runtime_lock.os, "kill") as kill,
            ):
                runtime_lock.terminate_lock_owner(owner, path=path)
                kill.assert_called_once_with(owner.identity.pid, runtime_lock.signal.SIGTERM)

            stale_identity = runtime_lock.ProcessIdentity(
                pid=owner.identity.pid,
                start_ticks=owner.identity.start_ticks + 1,
                ppid=owner.identity.ppid,
                uid=owner.identity.uid,
                user=owner.identity.user,
                command=owner.identity.command,
                tty=owner.identity.tty,
                session=owner.identity.session,
                age_seconds=owner.identity.age_seconds,
            )
            stale = runtime_lock.RuntimeLockOwner(identity=stale_identity)
            with (
                patch.object(runtime_lock, "_is_sys_apps_identity", return_value=True),
                patch.object(runtime_lock.os, "kill") as kill,
            ):
                with self.assertRaises(runtime_lock.RuntimeLockError):
                    runtime_lock.terminate_lock_owner(stale, path=path)
                kill.assert_not_called()


if __name__ == "__main__":
    unittest.main()
