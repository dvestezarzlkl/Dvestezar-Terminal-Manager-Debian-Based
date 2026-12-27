"""Regression tests for updating the PHP runtime after the APT cutover."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot
from libs.app.php_manager import apt_retirement as retirement, apt_runtime as runtime, apt_update as update
from libs.app.php_manager.apt_archive import Archive, check_removed_packages
from libs.app.php_manager.apt_transition import BUILDS, DROPIN, Baseline, MigratedBuild, _override
from libs.app.php_manager.managed_health import WebProbe
from libs.app.php_manager.managed_install import ManagedInstallError


class MigratedUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        modules = ("apcu", "core", "redis")
        self.before = runtime.Runtime("8.2.37", modules, modules, ("1" * 64, "2" * 64))
        self.after = replace(self.before, version="8.2.38", executables=("3" * 64, "4" * 64))
        self.baseline = Baseline(
            replace(self.before, version="8.2.30"), (("php8.2-cli", "8.2.30"), ("php8.2-fpm", "8.2.30")),
            (), ("/run/php/php8.2-fpm.sock",), ("site.test",), 1, True, 9,
        )
        self.origin = retirement.Retirement(
            BUILDS / ("a" * 64), self.baseline, self.before, WebProbe("site.test", "/health.php"), 123,
        )
        self.target = MigratedBuild(BUILDS / ("b" * 64), self.baseline, self.after, "e" * 64)

    def test_candidate_carries_the_active_profile_after_package_removal(self) -> None:
        with tempfile.TemporaryDirectory() as work:
            old, new = (Path(work) / label for label in ("old", "new"))
            (old / runtime.MODULES).mkdir(parents=True)
            (new / runtime.MODULES).mkdir(parents=True)
            (old / runtime.MODULES / "redis.so").write_bytes(b"locally verified PECL module")
            for sapi, mode in (("cli", 0o644), ("fpm", 0o600)):
                (old / sapi).mkdir()
                ini = old / sapi / "php.ini"
                ini.write_bytes(runtime._ini_header(runtime.CURRENT) + f"; {sapi} profile\nextension=redis.so\n".encode())
                ini.chmod(mode)
            with (
                patch.object(runtime, "_ini_sources", side_effect=AssertionError("APT configuration")),
                patch.object(runtime, "_pecl", side_effect=AssertionError("APT extension")),
                patch.object(runtime, "_protected", return_value=True),
                patch.object(runtime, "snapshot_managed_path", side_effect=lambda path:
                             ManagedPathSnapshot(path, "file", mode=path.stat().st_mode & 0o777,
                                                 uid=0, data=path.read_bytes())),
                patch.object(runtime, "_validate_artifact_runtime", return_value=self.after) as validate,
            ):
                target = runtime.configure_update_candidate(new, old, self.before, Mock(), retirement.CONF)
            self.assertEqual(target, self.after)
            self.assertEqual((new / runtime.MODULES / "redis.so").read_bytes(),
                             (old / runtime.MODULES / "redis.so").read_bytes())
            for sapi in ("cli", "fpm"):
                ini, original = new / sapi / "php.ini", old / sapi / "php.ini"
                self.assertEqual(ini.read_bytes(), original.read_bytes())
                self.assertEqual(ini.stat().st_mode & 0o777, original.stat().st_mode & 0o777)
            self.assertEqual(validate.call_args.args[-1], retirement.CONF)

    def test_previous_is_bound_to_the_active_build(self) -> None:
        unrelated = BUILDS / ("c" * 64)
        history = ManagedPathSnapshot(
            update.PREVIOUS, "file", mode=0o600, uid=0, gid=0,
            data=json.dumps({"schema": 1, "current": unrelated.name, "previous": self.target.path.name}).encode(),
        )
        self.assertIsNone(update._previous_path(self.origin.build, history))
        with self.assertRaisesRegex(ManagedInstallError, "receipt_check"):
            update._previous_path(self.origin.build, replace(history, mode=0o644))

    def test_existing_packages_block_standalone_build_update(self) -> None:
        with (
            patch.object(retirement, "retired", return_value=True),
            patch.object(retirement, "_read", return_value=self.origin),
            patch("libs.app.php_manager.apt_archive._run", return_value="config-files\nunpacked"),
            patch.object(retirement, "_verified") as check,
            self.assertRaisesRegex(ManagedInstallError, "apt_package_set"),
        ):
            retirement.review_migrated_runtime(self.origin.probe)
        check.assert_not_called()

    def test_retained_conffiles_are_allowed_but_incomplete_packages_are_not(self) -> None:
        for states in ("", "config-files\nnot-installed\nconfig-files"):
            with patch("libs.app.php_manager.apt_archive._run", return_value=states):
                check_removed_packages()
        for state in ("installed", "unpacked", "half-installed", "half-configured", "triggers-awaited"):
            with self.subTest(state=state), patch("libs.app.php_manager.apt_archive._run", return_value=state), \
                    self.assertRaisesRegex(ManagedInstallError, "apt_package_set"):
                check_removed_packages()

    def test_stale_review_cannot_touch_the_runtime(self) -> None:
        control = ManagedPathSnapshot(DROPIN, "file", data=_override(self.origin.build.name))
        history = ManagedPathSnapshot(update.PREVIOUS, "missing")
        reviewed = update.BuildSwitch(Path("/candidate.zip"), self.origin, self.target, control, history)

        @contextmanager
        def review(*_args):
            yield replace(reviewed, origin=replace(self.origin, pid=456)), Path("/candidate")

        with (
            patch.object(update, "retirement_lock", return_value=nullcontext()),
            patch.object(update, "_review", review),
            patch.object(update, "_switch") as switch,
            self.assertRaisesRegex(ManagedInstallError, "plan_changed"),
        ):
            update.apply_build_switch(reviewed)
        switch.assert_not_called()

    def test_failed_health_restores_pointer_state_and_previous_history(self) -> None:
        for detached in (False, True):
            with self.subTest(detached=detached):
                origin = self.origin
                if detached:
                    origin = replace(origin, backup=Archive("a" * 64, origin.baseline.packages), pools_hash="f" * 64)
                    control = ManagedPathSnapshot(retirement.STATE, "file", mode=0o600,
                                                  data=retirement._state_data(origin))
                else:
                    control = ManagedPathSnapshot(DROPIN, "file", mode=0o644, data=_override(origin.build.name))
                history = ManagedPathSnapshot(update.PREVIOUS, "file", data=b"previous verified history")
                selected = update.BuildSwitch(Path("/path.zip"), origin, self.target, control, history)
                pointer = {runtime.CURRENT: origin.build}
                files = {control.path: control.data, history.path: history.data}

                def restart(expected: retirement.Retirement) -> None:
                    self.assertEqual(pointer[runtime.CURRENT], expected.build)
                    if detached:
                        self.assertEqual(files[control.path], retirement._state_data(expected))
                    if expected.build != origin.build:
                        raise ManagedInstallError("web_probe", "HTTP 503")

                with (
                    patch.object(update, "_publish_build"),
                    patch.object(update, "review_migrated_runtime", return_value=origin),
                    patch.object(update, "_control_snapshot", return_value=control),
                    patch.object(update, "snapshot_managed_path", return_value=history),
                    patch.object(update, "publish_link", side_effect=pointer.__setitem__),
                    patch.object(update, "ensure_managed_file", side_effect=lambda path, data, **kw:
                                 files.__setitem__(path, data)),
                    patch.object(update, "restore_managed_path", side_effect=lambda saved:
                                 files.__setitem__(saved.path, saved.data)),
                    patch.object(update, "_restart_and_verify", side_effect=restart) as verify,
                    self.assertRaisesRegex(ManagedInstallError, "restored") as failure,
                ):
                    update._switch(selected, self.target.path)
                self.assertEqual(failure.exception.detail, "web_probe HTTP 503")
                self.assertEqual(pointer[runtime.CURRENT], origin.build)
                self.assertEqual(files, {control.path: control.data, history.path: history.data})
                self.assertEqual(verify.call_args.args, (origin,))


if __name__ == "__main__":
    unittest.main()
