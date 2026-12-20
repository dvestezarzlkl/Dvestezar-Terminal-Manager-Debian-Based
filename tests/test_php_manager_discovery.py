"""Safety and provenance regression checks for the PHP inventory."""

import json
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from libs.app.php_manager.discovery import (
    PackageEvidence,
    _run,
    _abi_output,
    _sections,
    candidate_binaries,
    detect_ispconfig,
    discover_php,
    inspect_cli,
)


def _runner_factory(calls):
    def run(binary, *args):
        calls.append((binary, args))
        if args == ("-v",):
            return subprocess.CompletedProcess(
                [binary, *args], 0, "PHP 8.2.35 (cli)\n", ""
            )
        if args == ("-m",):
            return subprocess.CompletedProcess(
                [binary, *args], 0, "[PHP Modules]\njson\n[Zend Modules]\nOPcache\n", ""
            )
        if args == ("-i",):
            return subprocess.CompletedProcess(
                [binary, *args],
                0,
                "PHP API => 20220829\n"
                "PHP Extension => API20220829,NTS\n"
                "Zend Extension => API420220829,NTS\n"
                "extension_dir => /usr/lib/php/20220829 => /usr/lib/php/20220829\n"
                "password => fixture-secret => fixture-secret\n",
                "",
            )
        if args == ("-q", "-i"):
            return subprocess.CompletedProcess(
                [binary, *args], 0,
                '<td class="e">Loaded Configuration File </td>'
                '<td class="v">/etc/php/8.2/cgi/php.ini </td>', "",
            )
        if args == ("--ini",):
            return subprocess.CompletedProcess(
                [binary, *args],
                0,
                "Loaded Configuration File: /etc/php/php.ini\n",
                "",
            )
        raise AssertionError(f"unexpected runner arguments: {args!r}")

    return run


class PHPDiscoveryTests(unittest.TestCase):
    def test_abi_parser_keeps_only_allowlisted_fields(self):
        self.assertEqual(
            _abi_output(
                "PHP API => 20250925\n"
                "PHP Extension => 20250925\n"
                "Zend Extension => 420250925\n"
                "extension_dir => /usr/lib/php/20250925 => /usr/lib/php/20250925\n"
                "password => do-not-export\n"
            ),
            {
                "php_api": "20250925",
                "php_extension_build": "20250925",
                "zend_extension_build": "420250925",
                "extension_dir": "/usr/lib/php/20250925",
            },
        )

    def test_sections(self):
        self.assertEqual(
            _sections("[PHP Modules]\njson\n[Zend Modules]\nOPcache\n"),
            {"PHP Modules": ["json"], "Zend Modules": ["OPcache"]},
        )

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                self.assertEqual(candidate_binaries([directory], path_env=""), [])
                inventory = discover_php(
                    [directory],
                    path_env="",
                    systemd_roots=[],
                    pool_roots=[],
                    ispconfig_marker_paths=[],
                )
                self.assertEqual(inventory["installations"], [])

    def test_unverified_candidate_is_never_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "php8.2"
            path.write_text("this is not trusted PHP", encoding="utf-8")
            runner = Mock(side_effect=AssertionError("unverified candidate was run"))
            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                inventory = discover_php(
                    [directory],
                    path_env="",
                    trusted_system_roots=[],
                    executable_checker=lambda _path: True,
                    runner=runner,
                    systemd_roots=[],
                    pool_roots=[],
                    ispconfig_marker_paths=[],
                )

            self.assertEqual(inventory["installations"], [])
            self.assertEqual(len(inventory["unverified_candidates"]), 1)
            candidate = inventory["unverified_candidates"][0]
            self.assertEqual(candidate["trust"], "unverified")
            self.assertEqual(candidate["execution"], "not_allowed")
            runner.assert_not_called()

    def test_direct_path_is_not_an_authorization_to_run(self):
        runner = Mock(side_effect=AssertionError("raw path was run"))
        observed = inspect_cli("/path/that/is/not/a/php/binary", runner=runner)
        self.assertEqual(observed["status"], "unverified")
        self.assertEqual(observed["error"], "candidate_not_verified")
        runner.assert_not_called()

    def test_distribution_and_sury_use_installed_package_evidence(self):
        cases = (
            ("php8.2", PackageEvidence("php8.2", "8.2.10-1ubuntu1"), "distribution"),
            ("php8.4", PackageEvidence("php8.4", "8.4.1-1~deb12u1"), "distribution"),
            (
                "php8.3",
                PackageEvidence("php8.3", "8.3.8-1+ubuntu20.04.1+deb.sury.org+1"),
                "sury",
            ),
        )
        for filename, package, expected in cases:
            with self.subTest(filename=filename):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / filename
                    path.write_text("fixture", encoding="utf-8")
                    calls = []
                    with patch(
                        "libs.app.php_manager.discovery.shutil.which", return_value=None
                    ):
                        inventory = discover_php(
                            [directory],
                            path_env="",
                            trusted_system_roots=[directory],
                            package_lookup=lambda _path, item=package: item,
                            executable_checker=lambda _path: True,
                            runner=_runner_factory(calls),
                            systemd_roots=[],
                            pool_roots=[],
                            ispconfig_marker_paths=[],
                        )

                    self.assertEqual(len(inventory["installations"]), 1)
                    installation = inventory["installations"][0]
                    self.assertEqual(installation["provenance"], expected)
                    self.assertEqual(installation["status"], "observed")
                    self.assertTrue(calls)

    def test_installed_package_without_origin_evidence_stays_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "php8.2"
            path.write_text("fixture", encoding="utf-8")
            runner = Mock(side_effect=AssertionError("unproven package was run"))
            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                inventory = discover_php(
                    [directory],
                    path_env="",
                    trusted_system_roots=[directory],
                    package_lookup=lambda _path: PackageEvidence(
                        "php8.2", "8.2.35-1"
                    ),
                    executable_checker=lambda _path: True,
                    runner=runner,
                    systemd_roots=[],
                    pool_roots=[],
                    ispconfig_marker_paths=[],
                )

            self.assertEqual(inventory["installations"], [])
            self.assertEqual(
                inventory["unverified_candidates"][0]["trust_reason"],
                "installed_package_origin_unproven",
            )
            runner.assert_not_called()

    def test_managed_build_is_metadata_only_even_with_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            managed = Path(directory) / "phpsys"
            build = managed / "builds" / "8.2.35-build1"
            binary = build / "bin" / "php"
            binary.parent.mkdir(parents=True)
            binary.write_text("fixture", encoding="utf-8")

            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                no_manifest_runner = Mock(
                    side_effect=AssertionError("build without evidence was run")
                )
                no_manifest = discover_php(
                    [binary.parent],
                    path_env="",
                    trusted_system_roots=[],
                    managed_root=str(managed),
                    executable_checker=lambda _path: True,
                    runner=no_manifest_runner,
                    systemd_roots=[],
                    pool_roots=[],
                    ispconfig_marker_paths=[],
                )
                self.assertEqual(no_manifest["installations"], [])
                self.assertEqual(
                    no_manifest["unverified_candidates"][0]["trust_reason"],
                    "managed_build_evidence_missing",
                )
                no_manifest_runner.assert_not_called()

                (build / "build.json").write_text(
                    json.dumps(
                        {
                            "schema": "phpsys-build/v1",
                            "build_id": "8.2.35-build1",
                            "php_version": "8.2.35",
                            "binary": "bin/php",
                            "sha256": "0" * 64,
                            "target_os": "ubuntu-22.04",
                            "target_arch": "amd64",
                        }
                    ),
                    encoding="utf-8",
                )
                calls = []
                metadata_only = discover_php(
                    [binary.parent],
                    path_env="",
                    trusted_system_roots=[],
                    managed_root=str(managed),
                    executable_checker=lambda _path: True,
                    runner=_runner_factory(calls),
                    systemd_roots=[],
                    pool_roots=[],
                    ispconfig_marker_paths=[],
                )

            self.assertEqual(metadata_only["installations"], [])
            self.assertEqual(
                metadata_only["unverified_candidates"][0]["provenance"],
                "managed_build",
            )
            self.assertEqual(
                metadata_only["unverified_candidates"][0]["trust_reason"],
                "managed_build_integrity_unverified",
            )
            self.assertEqual(
                metadata_only["unverified_candidates"][0]["evidence"][0]["build_id"],
                "8.2.35-build1",
            )
            self.assertEqual(calls, [])

            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                conflict = discover_php(
                    [binary.parent],
                    path_env="",
                    trusted_system_roots=[],
                    managed_root=str(managed),
                    package_lookup=lambda _path: PackageEvidence(
                        "php8.2", "8.2.35-1ubuntu1"
                    ),
                    executable_checker=lambda _path: True,
                    runner=Mock(side_effect=AssertionError("conflicting origin was run")),
                    systemd_roots=[],
                    pool_roots=[],
                    ispconfig_marker_paths=[],
                )
            self.assertEqual(conflict["installations"], [])
            self.assertEqual(
                conflict["unverified_candidates"][0]["trust_reason"],
                "conflicting_origin_evidence",
            )

    def test_sapi_services_and_pools_stay_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("php8.2", "php-cgi8.2", "php-fpm8.2"):
                (bin_dir / name).write_text("fixture", encoding="utf-8")
            systemd = root / "systemd"
            systemd.mkdir()
            (systemd / "php8.2-fpm.service").write_text(
                "[Service]\nExecStart=/usr/sbin/php-fpm8.2\n", encoding="utf-8"
            )
            pool_root = root / "etc" / "php" / "8.2" / "fpm" / "pool.d"
            pool_root.mkdir(parents=True)
            (pool_root / "www.conf").write_text(
                "[www]\nlisten = /run/php.sock\npassword = fixture-secret\n",
                encoding="utf-8",
            )
            calls = []
            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                inventory = discover_php(
                    [bin_dir],
                    path_env="",
                    trusted_system_roots=[str(root)],
                    package_lookup=lambda _path: PackageEvidence(
                        "php8.2", "8.2.35-1ubuntu1"
                    ),
                    executable_checker=lambda _path: True,
                    runner=_runner_factory(calls),
                    systemd_roots=[str(systemd)],
                    service_probe=lambda _unit: {
                        "load_state": "loaded",
                        "active_state": "active",
                        "sub_state": "running",
                        "unit_file_state": "enabled",
                    },
                    pool_roots=[str(root / "etc")],
                    ispconfig_marker_paths=[],
                )

            self.assertEqual(
                sorted(inventory["sapis"]), ["cgi", "cli", "fpm"]
            )
            self.assertEqual(
                inventory["sapis"]["fpm"]["installations"][0]["modules"]["state"],
                "not_collected",
            )
            self.assertEqual(inventory["services"][0]["state"], "active")
            self.assertEqual(
                inventory["services"][0]["state_source"], "systemd_show"
            )
            self.assertEqual(
                inventory["services"][0]["systemd_observation"]["sub_state"],
                "running",
            )
            self.assertEqual(inventory["pools"][0]["name"], "www")
            self.assertEqual(
                inventory["pools"][0]["listen"],
                {"state": "observed", "kind": "unix_socket", "path": "/run/php.sock"},
            )
            self.assertEqual(inventory["pools"][0]["management_owner"], "unknown")
            self.assertEqual(
                inventory["pools"][0]["ispconfig_usage"]["state"], "not_collected"
            )
            self.assertEqual(
                inventory["pools"][0]["configuration_read"]["max_bytes"],
                256 * 1024,
            )
            self.assertFalse(inventory["pools"][0]["configuration_read"]["content_exposed"])
            self.assertNotIn("fixture-secret", json.dumps(inventory))
            self.assertFalse(inventory["configuration_policy"]["dbispconfig_access"])

    def test_ispconfig_usage_fixture_maps_server_php_usage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "ispconfig" / "server" / "lib" / "config.inc.php"
            marker.parent.mkdir(parents=True)
            marker.write_text("<?php", encoding="utf-8")
            pool_root = root / "etc" / "php" / "8.2" / "fpm" / "pool.d"
            pool_root.mkdir(parents=True)
            (pool_root / "www.conf").write_text("[www]\n", encoding="utf-8")

            with patch("libs.app.php_manager.discovery.shutil.which", return_value=None):
                inventory = discover_php(
                    [],
                    path_env="",
                    systemd_roots=[],
                    pool_roots=[str(root / "etc")],
                    ispconfig_marker_paths=[str(marker)],
                    ispconfig_path_probe=lambda path: path == marker,
                    ispconfig_usage_probe=lambda config, name: {
                        "state": "confirmed",
                        "server_php_id": 17,
                        "web_count": 3,
                    },
                )

            self.assertEqual(inventory["ispconfig"]["state"], "confirmed-present")
            self.assertEqual(
                inventory["pools"][0]["ispconfig_usage"],
                {
                    "state": "confirmed",
                    "authority": "authorized_read_only_provider",
                    "server_php_id": 17,
                    "web_count": 3,
                },
            )
            self.assertEqual(
                inventory["ispconfig"]["web_pool_usage"],
                {
                    "state": "collected",
                    "source": "authorized_read_only_provider",
                    "by_server_php_id": {
                        "17": {"pool_count": 1, "web_count": 3}
                    },
                },
            )

    def test_ispconfig_has_present_absent_and_unknown_states(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            present = root / "ispconfig" / "server" / "lib" / "config.inc.php"
            present.parent.mkdir(parents=True)
            present.write_text("<?php", encoding="utf-8")
            missing = root / "missing"
            probe = lambda path: path.exists()

            self.assertEqual(
                detect_ispconfig([str(present), str(missing)], path_probe=probe)["state"],
                "confirmed-present",
            )
            self.assertEqual(
                detect_ispconfig([str(missing)], path_probe=probe)["state"],
                "confirmed-absent",
            )

            def inaccessible(_path):
                raise PermissionError("fixture")

            self.assertEqual(
                detect_ispconfig([str(present)], path_probe=inaccessible)["state"],
                "unknown",
            )

    def test_runner_uses_minimal_environment(self):
        completed = subprocess.CompletedProcess(["php", "-v"], 0, "", "")
        with patch("libs.app.php_manager.discovery.subprocess.run", return_value=completed) as run:
            _run("/usr/bin/php", "-v")
        kwargs = run.call_args.kwargs
        self.assertNotEqual(kwargs["env"], dict(__import__("os").environ))
        self.assertNotIn("PHP_INI_SCAN_DIR", kwargs["env"])
        self.assertNotIn("PHPRC", kwargs["env"])
        self.assertEqual(kwargs["capture_output"], True)


if __name__ == "__main__":
    unittest.main()
