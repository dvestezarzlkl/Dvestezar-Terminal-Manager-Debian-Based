"""Regression coverage for immutable artifact downloads and the ISPConfig form."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from unittest import TestCase
from unittest.mock import patch

from libs.app.php_manager import ispconfig_api, managed_download
from libs.app.php_manager.ispconfig_form import RegistrationFields, RegistrationForm
from libs.app.php_manager.managed_install import ManagedInstallError, compatible_managed


class ParallelPHPTests(TestCase):
    def test_published_assets_are_distinct_and_focal_is_compatible(self) -> None:
        focal = {"os_id": "ubuntu", "version_id": "20.04", "arch": "x86_64"}
        noble = {**focal, "version_id": "24.04"}
        plans = [compatible_managed(platform, series)
                 for platform in (focal, noble) for series in ("8.2", "8.6")]
        self.assertEqual(len({managed_download.release_asset_name(plan) for plan in plans}), 4)
        self.assertEqual(len({plan.artifact.sha256 for plan in plans}), 4)
        self.assertEqual({plan.build.version for plan in plans}, {"8.2.37", "8.6.1"})
        with self.assertRaisesRegex(ManagedInstallError, "platform"):
            compatible_managed({**focal, "arch": "aarch64"}, "8.2")

    def test_fetch_checks_bytes_and_removes_private_staging(self) -> None:
        plan = compatible_managed({"os_id": "ubuntu", "version_id": "20.04", "arch": "x86_64"}, "8.2")
        payload = b"release artifact"
        plan = replace(plan, artifact=replace(plan.artifact, size=len(payload), sha256=sha256(payload).hexdigest()))
        with patch.object(managed_download, "build_opener") as build_opener:
            build_opener.return_value.open.return_value = BytesIO(payload)
            with managed_download.download_managed_release(plan) as path:
                self.assertEqual(path.read_bytes(), payload)
            self.assertFalse(path.exists())
            build_opener.return_value.open.return_value = BytesIO(b"X" * len(payload))
            with self.assertRaises(ManagedInstallError), managed_download.download_managed_release(plan):
                self.fail("Changed bytes must not reach the caller")

    def test_new_managed_pool_is_exported_before_panel_registration(self) -> None:
        from libs.app.php_manager.installation_usage import InstallationUsage, _managed_view
        from libs.app.php_manager.ispconfig_export import export_installation
        from libs.app.php_manager.ispconfig_registration import RegistrationMatch
        from libs.app.php_manager.managed_inventory import managed_php

        build = managed_php("8.6.1")
        pool = {
            "name": "www", "config": str(build.prefix / "etc/php-fpm.d/www.conf"),
            "php_version": None,
            "listen": {"state": "observed", "kind": "unix_socket", "path": str(build.socket)},
        }
        with patch("libs.app.php_manager.installation_usage.observe_fpm_service",
                   return_value={"active_state": "active"}):
            view = _managed_view(build, [pool])
        self.assertIsNone(pool["php_version"])
        usage = InstallationUsage(view, "confirmed-present", RegistrationMatch("not_registered"), None)
        with patch("libs.app.php_manager.ispconfig_form._panel", return_value=(None, (), None)):
            exported = export_installation(usage)
        self.assertEqual(exported["pools"][0]["listen"]["path"], str(build.socket))
        self.assertIsNone(exported["ispconfig_registration"]["identity"]["server_php_id"])

    def test_api_readback_is_scoped_to_exact_server_and_registration(self) -> None:
        fields = RegistrationFields(
            "Parallel PHP", "y", 1, 0, 100, None, None, "phpsys-php82-fpm.service",
            "/etc/php", "/etc/php/pool.d", "/run/phpsys-php82", "/opt/phpsys/82/bin/php", None,
        )
        form = RegistrationForm("test", None, 13, None, (), (), fields, "registered", 1, ())
        row = dict(form.export()["form"], server_php_id=13)
        settings = ispconfig_api._ApiSettings("https://panel.test/remote/json.php", "reader", "local", None)
        with patch.object(ispconfig_api, "_settings", return_value=settings), \
                patch.object(ispconfig_api, "_call", side_effect=["session", [{**row, "server_id": 2}, row], True]) as call:
            self.assertEqual(ispconfig_api.review_api(form).state, "api_record_matches")
        self.assertEqual([entry.args[2] for entry in call.call_args_list], [
            "login", "server_get_php_versions", "logout",
        ])
        self.assertEqual(call.call_args_list[1].args[3]["server_id"], 1)
