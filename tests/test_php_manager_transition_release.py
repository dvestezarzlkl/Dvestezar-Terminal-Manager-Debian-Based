"""Cross-release APT rollback must verify its installed build, not a future pin."""

from contextlib import AbstractContextManager
from dataclasses import asdict, replace
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.app.php_manager import apt_runtime as runtime, apt_transition as txn
from libs.app.php_manager.managed_health import WebProbe
from libs.app.php_manager.managed_install import ManagedInstallError


class ReleaseIndependentRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.before = runtime.Runtime("8.2.30", ("core", "redis"), ("core", "redis"),
                                      ("a" * 64, "b" * 64))
        self.target = replace(self.before, version="8.2.37",
                              cli=("apcu", "core", "redis"), fpm=("apcu", "core", "redis"),
                              executables=("c" * 64, "d" * 64))
        self.base = txn.Baseline(
            self.before, (("php8.2-cli", "8.2.30"), ("php8.2-fpm", "8.2.30")),
            (("/etc/php/8.2/fpm/php.ini", "e" * 64),), ("/run/php/php8.2-fpm.sock",),
            ("site.test",), 1, True, 9,
        )
        self.build = txn.BUILDS / ("f" * 64)
        self.artifact = "1" * 64
        self.saved = txn._manifest(self.base, self.target, artifact=self.artifact)
        self.probe = WebProbe("site.test", "/probe.php")

    def snapshot(self, data: bytes) -> AbstractContextManager[Mock]:
        return patch.object(txn, "snapshot_managed_path", return_value=SimpleNamespace(data=data))

    def test_existing_schema_one_bytes_stay_compatible(self) -> None:
        expected = json.dumps({
            "schema": 1, "unit": txn.UNIT, "artifact": self.artifact,
            "baseline": asdict(self.base), "managed": asdict(self.target),
        }, sort_keys=True, indent=2).encode()
        self.assertEqual(self.saved, expected)
        with self.snapshot(self.saved), patch.object(txn, "transition_plan") as plan:
            txn._verify_saved_manifest(self.build, self.base, self.target)
        plan.assert_not_called()

    def test_every_observed_baseline_and_runtime_field_still_matters(self) -> None:
        changed = (
            replace(self.base, runtime=replace(self.before, version="8.2.31")),
            replace(self.base, packages=(("php8.2-cli", "8.2.31"),)),
            replace(self.base, config=(("/etc/php/8.2/fpm/php.ini", "0" * 64),)),
            replace(self.base, sockets=("/run/other.sock",)),
            replace(self.base, websites=("extra.test",)), replace(self.base, apache=None),
            replace(self.base, enabled=False), replace(self.base, registration=10),
        )
        with self.snapshot(self.saved):
            for source in changed:
                with self.subTest(source=source), self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                    txn._verify_saved_manifest(self.build, source, self.target)
            for target in (
                replace(self.target, version="8.2.38"), replace(self.target, cli=("core",)),
                replace(self.target, fpm=("core",)), replace(self.target, executables=("0" * 64, "d" * 64)),
            ):
                with self.subTest(target=target), self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                    txn._verify_saved_manifest(self.build, self.base, target)

    def test_malformed_record_never_falls_back_to_available_release(self) -> None:
        for record in (b"[]", b"null", b"{", b"{}", b'{"artifact":null}',
                       b'{"artifact":17}', b'{"artifact":""}', b'{"artifact":"wrong"}'):
            with self.subTest(record=record), self.snapshot(record), \
                    patch.object(txn, "transition_plan", side_effect=AssertionError("future pin")), \
                    self.assertRaisesRegex(ManagedInstallError, "receipt_check"):
                txn._verify_saved_manifest(self.build, self.base, self.target)

    def test_other_schema_unit_and_extra_fields_are_rejected(self) -> None:
        for key, value in (("schema", 2), ("unit", "other.service"), ("extra", True)):
            record = json.loads(self.saved)
            record[key] = value
            raw = json.dumps(record, sort_keys=True, indent=2).encode()
            with self.subTest(key=key), self.snapshot(raw), \
                    self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                txn._verify_saved_manifest(self.build, self.base, self.target)

    def test_rollback_review_does_not_resolve_any_future_build_profile(self) -> None:
        service = Mock()
        with (
            patch.object(txn, "transition_plan", side_effect=AssertionError("future pin")) as plan,
            patch.object(txn, "_pointer", return_value=self.build),
            patch.object(txn, "transition_present", return_value=True),
            patch.object(txn, "_snapshot", return_value=(self.base, service)),
            patch.object(txn, "active_transition", return_value=self.build),
            patch.object(txn, "inspect_runtime", return_value=self.target),
            patch.object(txn, "_health", return_value=42),
            self.snapshot(self.saved),
        ):
            change = txn.review_transfer(None, self.probe)
        self.assertTrue(change.rollback)
        self.assertEqual(change.master, 42)
        self.assertEqual(change.destination, self.before)
        self.assertEqual(change.build, self.build)
        plan.assert_not_called()

    def test_new_migration_still_requires_a_current_pinned_artifact(self) -> None:
        with (
            patch.object(txn, "_pointer", return_value=None),
            patch.object(txn, "transition_present", return_value=False),
            patch.object(txn, "_snapshot", return_value=(self.base, Mock())),
            patch.object(txn, "transition_plan", side_effect=ManagedInstallError("platform")) as plan,
            self.assertRaisesRegex(ManagedInstallError, "platform"),
        ):
            txn.review_transfer(Path("/new.zip"), self.probe)
        plan.assert_called_once()

    def test_new_manifest_records_the_current_pinned_artifact(self) -> None:
        current = SimpleNamespace(artifact=SimpleNamespace(sha256="2" * 64))
        with patch.object(txn, "transition_plan", return_value=current):
            raw = txn._manifest(self.base, self.target)
        self.assertEqual(json.loads(raw)["artifact"], "2" * 64)

    def test_managed_health_uses_installed_apcu_and_keeps_web_module_check(self) -> None:
        service = Mock()
        service.status.return_value = SimpleNamespace(MainPID=42)
        service.enabled.return_value = True
        probe = Mock(spec=WebProbe)
        with (
            patch.object(txn, "transition_plan", side_effect=AssertionError("future APCu")),
            patch.object(Path, "samefile", return_value=True),
            patch.object(txn, "inspect_runtime", return_value=self.target),
            patch.object(txn, "_wait_socket") as socket,
            patch.object(txn, "inspect_apcu_version", return_value="5.1.28") as apcu,
        ):
            self.assertEqual(txn._health(service, self.base, self.target, True, probe), 42)
        apcu.assert_called_once_with(txn.CURRENT)
        socket.assert_called_once_with(Path(self.base.sockets[0]))
        probe.verify_runtime.assert_called_once_with("8.2.37", 42, "5.1.28", self.target.fpm)

    def test_missing_installed_apcu_rejects_managed_health(self) -> None:
        service = Mock()
        service.status.return_value = SimpleNamespace(MainPID=42)
        service.enabled.return_value = True
        probe = Mock(spec=WebProbe)
        with (
            patch.object(Path, "samefile", return_value=True),
            patch.object(txn, "inspect_runtime", return_value=self.target),
            patch.object(txn, "_wait_socket"),
            patch.object(txn, "inspect_apcu_version", side_effect=ManagedInstallError("apt_runtime")),
            self.assertRaisesRegex(ManagedInstallError, "apt_runtime"),
        ):
            txn._health(service, self.base, self.target, True, probe)
        probe.verify_runtime.assert_not_called()

    def test_distribution_health_does_not_require_managed_apcu(self) -> None:
        service = Mock()
        service.status.return_value = SimpleNamespace(MainPID=42)
        service.enabled.return_value = True
        probe = Mock(spec=WebProbe)
        with (
            patch.object(txn, "transition_plan", side_effect=AssertionError("future profile")),
            patch.object(Path, "samefile", return_value=True),
            patch.object(Path, "is_symlink", return_value=False),
            patch.object(txn, "inspect_runtime", return_value=self.before),
            patch.object(txn, "_wait_socket"),
            patch.object(txn, "inspect_apcu_version") as apcu,
        ):
            txn._health(service, self.base, self.before, False, probe)
        apcu.assert_not_called()
        probe.verify_runtime.assert_called_once_with("8.2.30", 42, None, self.before.fpm)


class InstalledApcuTests(unittest.TestCase):
    def test_exact_cli_config_and_version_for_website_check(self) -> None:
        root = Path("/opt/phpsys/apt82/current")
        with patch.object(runtime, "_php", return_value="5.1.28") as php:
            self.assertEqual(runtime.inspect_apcu_version(root), "5.1.28")
        php.assert_called_once_with(
            root / "bin/php", "-c", str(root / "cli/php.ini"),
            "-r", 'echo phpversion("apcu") ?: "";',
        )

    def test_missing_or_unexpected_output_fails_closed(self) -> None:
        for version in ("", "false", "5.1", "5.1.28\n", "5.1.28 warning", "Version => 5.1.28"):
            with self.subTest(version=version), patch.object(runtime, "_php", return_value=version), \
                    self.assertRaisesRegex(ManagedInstallError, "apt_runtime"):
                runtime.inspect_apcu_version(Path("/unused"))


if __name__ == "__main__":
    unittest.main()

