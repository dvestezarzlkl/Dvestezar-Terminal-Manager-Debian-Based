from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from libs.JBLibs.sftp.sambaPoint import (
    ManagedCIFSInvariantError,
    ManagedCIFSTargetNotEmptyError,
)

from libs.app.menus.app_33_sftpmanagr import cifs_reconcile
from libs.app.menus.app_33_sftpmanagr import cifs_reconcile_service as service


class SftpCifsHeadlessTests(unittest.TestCase):
    def test_headless_reconcile_uses_shared_global_contract(self):
        with (
            patch.object(cifs_reconcile.os, "geteuid", return_value=0),
            patch.object(
                cifs_reconcile.smbHelp,
                "reconcileAllManagedCIFS",
                return_value=24,
            ) as reconcile,
        ):
            self.assertEqual(cifs_reconcile.main(), 0)

        reconcile.assert_called_once_with(
            allow_samba_restart=True,
            settle_timeout=cifs_reconcile.BOOT_RECONCILE_SETTLE_SECONDS,
        )

    def test_headless_reconcile_retries_transient_failure_in_process(self):
        with (
            patch.object(cifs_reconcile.os, "geteuid", return_value=0),
            patch.object(
                cifs_reconcile.smbHelp,
                "reconcileAllManagedCIFS",
                side_effect=[
                    RuntimeError("network not ready"),
                    RuntimeError("smbd not ready"),
                    24,
                ],
            ) as reconcile,
            patch.object(cifs_reconcile.time, "sleep") as sleep,
        ):
            self.assertEqual(cifs_reconcile.main(), 0)

        self.assertEqual(reconcile.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        sleep.assert_called_with(cifs_reconcile.BOOT_RECONCILE_RETRY_SECONDS)

    def test_headless_reconcile_returns_nonzero_after_bounded_retries(self):
        with (
            patch.object(cifs_reconcile.os, "geteuid", return_value=0),
            patch.object(
                cifs_reconcile.smbHelp,
                "reconcileAllManagedCIFS",
                side_effect=RuntimeError("missing mount"),
            ) as reconcile,
            patch.object(cifs_reconcile.time, "sleep") as sleep,
        ):
            self.assertEqual(cifs_reconcile.main(), 1)

        self.assertEqual(
            reconcile.call_count,
            cifs_reconcile.BOOT_RECONCILE_ATTEMPTS,
        )
        self.assertEqual(
            sleep.call_count,
            cifs_reconcile.BOOT_RECONCILE_ATTEMPTS - 1,
        )

    def test_headless_reconcile_does_not_retry_nonempty_target(self):
        error = ManagedCIFSTargetNotEmptyError("/jail/alice/docs")
        with (
            patch.object(cifs_reconcile.os, "geteuid", return_value=0),
            patch.object(
                cifs_reconcile.smbHelp,
                "reconcileAllManagedCIFS",
                side_effect=error,
            ) as reconcile,
            patch.object(cifs_reconcile.time, "sleep") as sleep,
        ):
            self.assertEqual(cifs_reconcile.main(), 1)

        reconcile.assert_called_once_with(
            allow_samba_restart=True,
            settle_timeout=cifs_reconcile.BOOT_RECONCILE_SETTLE_SECONDS,
        )
        sleep.assert_not_called()

    def test_headless_reconcile_does_not_retry_unexpected_live_mount(self):
        error = ManagedCIFSInvariantError(
            unexpected=[
                ("//127.0.0.1/sftp_mount_stale", "/jail/stale"),
            ]
        )
        with (
            patch.object(cifs_reconcile.os, "geteuid", return_value=0),
            patch.object(
                cifs_reconcile.smbHelp,
                "reconcileAllManagedCIFS",
                side_effect=error,
            ) as reconcile,
            patch.object(cifs_reconcile.time, "sleep") as sleep,
        ):
            self.assertEqual(cifs_reconcile.main(), 1)

        reconcile.assert_called_once()
        sleep.assert_not_called()

    def test_headless_reconcile_requires_root(self):
        with patch.object(cifs_reconcile.os, "geteuid", return_value=1000):
            self.assertEqual(cifs_reconcile.main(), 77)


class SftpCifsServiceTests(unittest.TestCase):
    @staticmethod
    def _root(tmp: str) -> Path:
        root = Path(tmp) / "sys_apps"
        root.mkdir()
        runner = root / "run.sh"
        runner.write_text("#!/bin/sh\n", encoding="utf-8")
        runner.chmod(0o755)
        return root

    def test_rendered_service_is_bionic_compatible_oneshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            rendered = service.render_service(root)

        self.assertIn("Requires=smbd.service", rendered)
        self.assertIn(
            "After=network-online.target smbd.service remote-fs.target",
            rendered,
        )
        self.assertIn("--sftp-cifs-reconcile", rendered)
        self.assertIn("Type=oneshot", rendered)
        self.assertIn("TimeoutStartSec=180s", rendered)
        self.assertNotIn("Restart=", rendered)
        self.assertNotIn("RestartSec=", rendered)
        self.assertNotIn("StartLimit", rendered)
        self.assertIn("WantedBy=multi-user.target", rendered)

    def test_sync_install_enables_service_without_starting_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            unit_dir = Path(tmp) / "units"
            unit_dir.mkdir()
            configured = [
                ("//127.0.0.1/sftp_mount_alice_docs", "/jail/alice/docs"),
            ]
            commands = []

            def systemctl(*args):
                commands.append(args)

            with (
                patch.object(service.os, "geteuid", return_value=0),
                patch.object(
                    service.smbHelp,
                    "getConfiguredManagedCIFS",
                    return_value=configured,
                ),
                patch.object(service, "_verify_unit"),
                patch.object(service, "_systemctl", side_effect=systemctl),
                patch.object(service, "_is_enabled", return_value=True),
            ):
                self.assertTrue(
                    service.sync_install(root=root, unit_dir=unit_dir)
                )

            unit = unit_dir / service.SERVICE_NAME
            self.assertTrue(unit.is_file())
            self.assertTrue(
                unit.read_text(encoding="utf-8").startswith(
                    service.MANAGED_MARKER
                )
            )
            self.assertIn(("daemon-reload",), commands)
            self.assertIn(("enable", service.SERVICE_NAME), commands)
            self.assertFalse(any("--now" in call for call in commands))

    def test_sync_install_removes_owned_service_when_no_managed_cifs_remain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            unit_dir = Path(tmp) / "units"
            unit_dir.mkdir()
            unit = unit_dir / service.SERVICE_NAME
            unit.write_text(
                service.MANAGED_MARKER + "[Unit]\nDescription=test\n",
                encoding="utf-8",
            )
            commands = []

            with (
                patch.object(service.os, "geteuid", return_value=0),
                patch.object(
                    service.smbHelp,
                    "getConfiguredManagedCIFS",
                    return_value=[],
                ),
                patch.object(service, "_is_enabled", return_value=True),
                patch.object(
                    service,
                    "_systemctl",
                    side_effect=lambda *args: commands.append(args),
                ),
            ):
                self.assertFalse(
                    service.sync_install(root=root, unit_dir=unit_dir)
                )

            self.assertFalse(unit.exists())
            self.assertIn(("disable", service.SERVICE_NAME), commands)
            self.assertIn(("daemon-reload",), commands)

    def test_sync_install_never_overwrites_unmanaged_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            unit_dir = Path(tmp) / "units"
            unit_dir.mkdir()
            unit = unit_dir / service.SERVICE_NAME
            unit.write_text(
                "[Unit]\nDescription=admin owned\n",
                encoding="utf-8",
            )
            with (
                patch.object(service.os, "geteuid", return_value=0),
                patch.object(
                    service.smbHelp,
                    "getConfiguredManagedCIFS",
                    return_value=[
                        (
                            "//127.0.0.1/sftp_mount_alice_docs",
                            "/jail/alice/docs",
                        )
                    ],
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "Refusing to replace unmanaged",
                ):
                    service.sync_install(root=root, unit_dir=unit_dir)

            self.assertIn(
                "admin owned",
                unit.read_text(encoding="utf-8"),
            )


class SftpCifsIntegrationContractTests(unittest.TestCase):
    def test_headless_entrypoint_precedes_interactive_menu_import(self):
        path = Path(__file__).resolve().parents[1] / "venv_run.py"
        code = path.read_text(encoding="utf-8")
        self.assertIn('"--sftp-cifs-reconcile"', code)
        self.assertLess(
            code.index('"--sftp-cifs-reconcile"'),
            code.index("import libs.app.menus.menuBoss"),
        )

    def test_setup_syncs_boot_service_after_run_wrapper_exists(self):
        path = Path(__file__).resolve().parents[1] / "setup.sh"
        code = path.read_text(encoding="utf-8")
        create_marker = 'if [ ! -x "$RUN_WRAPPER" ]; then'
        service_marker = "cifs_reconcile_service --sync-install"
        self.assertIn(service_marker, code)
        self.assertGreater(
            code.index(service_marker),
            code.index(create_marker),
        )


if __name__ == "__main__":
    unittest.main()
