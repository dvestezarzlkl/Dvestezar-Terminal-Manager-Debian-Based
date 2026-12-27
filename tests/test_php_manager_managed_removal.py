"""Tests for fail-closed removal of independent PHP slots."""

from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot
from libs.app.php_manager import apache_handlers, managed_remove
from libs.app.php_manager.ispconfig_registration import AssignedWebsite, Registration
from libs.app.php_manager.managed_install import ManagedInstallError
from libs.app.php_manager.managed_inventory import managed_php
from libs.app.php_manager.managed_revisions import BuildIdentity


class ManagedRemovalTests(TestCase):
    def _plan(self, *blockers: managed_remove.RemovalBlocker) -> managed_remove.Removal:
        build = managed_php("8.4.29")
        return managed_remove.Removal(
            BuildIdentity(build, "0" * 64), ManagedPathSnapshot(build.unit_file, "file"),
            ManagedPathSnapshot(build.receipt, "file"), "fingerprint", "active", True, 123,
            (), (), (), None, blockers,
        )

    def test_registration_matches_exact_legacy_prefix_and_preserves_owned_site(self) -> None:
        build = managed_php("8.2.37")
        stock = Registration(12, True, {"php_fpm_init_script": "php8.2-fpm"}, 1, 0)
        own = Registration(13, True, {"php_cli_binary": str(build.prefix / "bin/php")}, 1, 1)
        with patch.object(managed_remove, "detect_ispconfig", return_value={"state": "confirmed-present"}), \
                patch.object(managed_remove, "read_registrations", return_value=(stock, own)), \
                patch.object(managed_remove, "read_assigned_websites",
                             side_effect=[(AssignedWebsite("php82.test", False),), ()]):
            registrations, sites, blockers = managed_remove._panel_usage(build)
        self.assertEqual(registrations, (13,))
        self.assertEqual(sites, ("php82.test",))
        self.assertEqual([blocker.code for blocker in blockers], ["ispconfig_webs", "ispconfig_registered"])

    def test_blocker_and_changed_review_stop_before_service_mutation(self) -> None:
        review = self._plan()
        blocked = self._plan(managed_remove.RemovalBlocker("process_in_use", "1234"))
        with patch.object(managed_remove, "managed_slot_lock", return_value=nullcontext()) as lock, \
                patch.object(managed_remove, "review_removal", return_value=replace(review, pid=456)), \
                patch.object(managed_remove, "c_service") as service:
            with self.assertRaisesRegex(ManagedInstallError, "removal_blocked"):
                managed_remove.apply_removal(blocked)
            lock.assert_not_called()
            with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                managed_remove.apply_removal(review)
            service.assert_not_called()

    def test_apache_recognizes_exact_socket_in_active_access_file(self) -> None:
        with TemporaryDirectory() as work:
            root = Path(work)
            main = root / "site.conf"
            web = root / "web"
            web.mkdir()
            main.write_text(f'<Directory "{web}">\nAllowOverride All\n</Directory>\n', encoding="utf-8")
            override = web / ".htaccess"
            override.write_text('SetHandler "proxy:unix:/var/run/phpsys-php84/www.sock|fcgi://localhost"\n',
                                encoding="utf-8")
            build = managed_php("8.4.29")
            with patch.object(apache_handlers, "_apache_dump", return_value=f" (*) {main}\n"), \
                    patch.object(Path, "is_file", return_value=True):
                self.assertEqual(apache_handlers.read_apache_references((build.socket.parent,)), (str(override),))
                self.assertEqual(apache_handlers.read_apache_references((Path("/run/phpsys-php85"),)), ())
                override.write_text('SetHandler "proxy:unix:${SOME_SOCKET}|fcgi://localhost"\n', encoding="utf-8")
                self.assertIsNone(apache_handlers.read_apache_references((build.socket.parent,)))
