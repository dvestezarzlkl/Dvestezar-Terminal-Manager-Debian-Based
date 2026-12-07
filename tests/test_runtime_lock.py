from __future__ import annotations

from pathlib import Path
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
