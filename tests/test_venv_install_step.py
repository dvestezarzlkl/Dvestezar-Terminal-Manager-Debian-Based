from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

import venv_install_step as install_step


class SysAppsLauncherSymlinkTests(unittest.TestCase):
    @staticmethod
    def _app_root(tmp: str, name: str = "sys_apps") -> Path:
        root = Path(tmp) / name
        root.mkdir()
        script = root / "sys_apps.sh"
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(0o644)
        return root

    def test_creates_launcher_for_current_app_root_and_marks_script_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._app_root(tmp)
            link_dir = Path(tmp) / "bin"
            link_dir.mkdir()
            link = link_dir / "sys_apps"

            self.assertTrue(
                install_step.setup_sys_apps_symlink(
                    app_root=root,
                    link_path=link,
                )
            )

            self.assertTrue(link.is_symlink())
            self.assertEqual(link.resolve(), (root / "sys_apps.sh").resolve())
            self.assertTrue(os.access(root / "sys_apps.sh", os.X_OK))

    def test_repairs_stale_launcher_after_app_directory_move(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_root = self._app_root(tmp, "old_sys_apps")
            new_root = self._app_root(tmp, "new_sys_apps")
            link_dir = Path(tmp) / "bin"
            link_dir.mkdir()
            link = link_dir / "sys_apps"
            link.symlink_to(old_root / "sys_apps.sh")

            self.assertTrue(
                install_step.setup_sys_apps_symlink(
                    app_root=new_root,
                    link_path=link,
                )
            )

            self.assertTrue(link.is_symlink())
            self.assertEqual(link.resolve(), (new_root / "sys_apps.sh").resolve())

    def test_repairs_broken_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._app_root(tmp)
            link_dir = Path(tmp) / "bin"
            link_dir.mkdir()
            link = link_dir / "sys_apps"
            link.symlink_to(Path(tmp) / "missing" / "sys_apps.sh")

            self.assertTrue(
                install_step.setup_sys_apps_symlink(
                    app_root=root,
                    link_path=link,
                )
            )

            self.assertEqual(link.resolve(), (root / "sys_apps.sh").resolve())

    def test_refuses_to_replace_non_symlink_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._app_root(tmp)
            link_dir = Path(tmp) / "bin"
            link_dir.mkdir()
            link = link_dir / "sys_apps"
            link.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            with self.assertRaisesRegex(
                RuntimeError,
                "not a symlink",
            ):
                install_step.setup_sys_apps_symlink(
                    app_root=root,
                    link_path=link,
                )

            self.assertFalse(link.is_symlink())
            self.assertIn("exit 0", link.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
