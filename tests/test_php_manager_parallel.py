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
