from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.app.menus.app_30_ssh import user_access_policy as access


class UserAccessPolicyRestoreTests(unittest.TestCase):
    def _paths(self, root: Path) -> access.UserAccessPolicyPaths:
        return access.UserAccessPolicyPaths(
            desired_dir=root / "desired",
            legacy_desired_dir=root / "legacy-desired",
            sshd_main=root / "sshd_config",
            sshd_dir=root / "sshd_config.d",
            backups=root / "backups",
            pending_ack=root / "pending.json",
        )

    def test_restore_live_backup_accepts_only_managed_backup_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = self._paths(root)
            backup = paths.backups / "20261210-alice-test"
            backup.mkdir(parents=True)
            with (
                patch.object(
                    access.pwd,
                    "getpwnam",
                    return_value=SimpleNamespace(),
                ),
                patch.object(access, "_restore_from_backup") as restore,
            ):
                access.restore_live_backup(
                    "alice",
                    backup,
                    paths=paths,
                )
        restore.assert_called_once()
        self.assertEqual(restore.call_args.args[0], "alice")
        self.assertEqual(restore.call_args.args[2], backup.resolve())

    def test_restore_live_backup_rejects_outside_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = self._paths(root)
            outside = root / "outside"
            outside.mkdir()
            with patch.object(
                access.pwd,
                "getpwnam",
                return_value=SimpleNamespace(),
            ):
                with self.assertRaises(access.UserAccessPolicyError):
                    access.restore_live_backup(
                        "alice",
                        outside,
                        paths=paths,
                    )


if __name__ == "__main__":
    unittest.main()
