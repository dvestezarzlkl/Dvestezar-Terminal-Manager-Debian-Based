"""Guarded PHP swaps, using real directories and an isolated service double."""

from contextlib import contextmanager, ExitStack
from collections.abc import Iterator
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from libs.app.php_manager.managed_revisions import Revision


@unittest.skipUnless(os.name == "posix", "Managed PHP needs a Unix filesystem")
class ManagedChangeTests(unittest.TestCase):
    def setUp(self) -> None:
        from libs.app.php_manager import managed_update as update, managed_revisions as revisions
        from libs.app.php_manager import managed_inventory as inventory
        from libs.app.php_manager.managed_install import compatible_php82

        self.update = update
        self.revisions = revisions
        self.inventory = inventory
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        # Map only our private fixture's owner to uid 0, as in a rootless user namespace.
        original_stat = Path.lstat

        def fixture_stat(path: Path) -> os.stat_result:
            info = original_stat(path)
            if not path.is_relative_to(self.tmp):
                return info
            return os.stat_result((*info[:4], 0, *info[5:]))

        stack.enter_context(patch.object(Path, "lstat", fixture_stat))
        stack.enter_context(patch.object(revisions, "_protected", return_value=True))
        stack.enter_context(patch.object(inventory, "_protected", return_value=True))
        stack.enter_context(patch.object(inventory, "_PREFIX_ROOT", self.tmp / "phpsys"))
        stack.enter_context(patch.object(inventory, "_RECORDS", self.tmp / "records"))
        self.plan = compatible_php82(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"))
        self.build = self.plan.build
        self.stage = self.tmp / "stage"
        self.origin = self.runtime(self.build.prefix, b"old")
        self.target = self.runtime(self.stage, b"new")
        self.build.receipt.parent.mkdir()
        self.build.receipt.write_bytes(self.origin.receipt)
        (self.build.prefix / "etc").mkdir()
        self.ini = self.build.prefix / "etc/php.ini"
        self.ini.write_bytes(b"keep this")
        self.service = Mock()
        self.service.restart.return_value = True
        self.change = update.Change(
            self.plan, self.stage, None, self.origin, self.target,
            update.ManagedPathSnapshot(self.build.receipt, "file", data=self.origin.receipt), True,
            "config", "unit", True, 123, (str(self.build.socket),), ("test.invalid",), 1,
        )
        self.check = stack.enter_context(patch.object(update, "check_running", return_value=123))
        stack.enter_context(patch.object(update, "_check_config"))
        self.cli = stack.enter_context(patch.object(update, "_check_cli"))
        self.installed = stack.enter_context(patch.object(update, "read_managed_builds", return_value=(self.build,)))
        stack.enter_context(patch.object(update, "snapshot_managed_path", return_value=self.change.receipt))
        stack.enter_context(patch.object(update, "ensure_managed_file",
                                         side_effect=lambda path, data, **kw: path.write_bytes(data)))
        stack.enter_context(patch.object(update, "restore_managed_path",
                                         side_effect=lambda snapshot: snapshot.path.write_bytes(snapshot.data)))
        stack.enter_context(patch.object(revisions, "ensure_managed_directory",
                                         side_effect=lambda path, **kw: path.mkdir()))

    def runtime(self, root: Path, data: bytes) -> "Revision":
        for name in self.inventory.RUNTIME_DIRS:
            (root / name).mkdir(parents=True)
        for file in ("bin/php", "sbin/php-fpm"):
            (root / file).write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        record = dict(schema="phpsys-installed/v1", version="8.2.37", cli_sha256=sha, fpm_sha256=sha)
        return self.revisions.revision(self.build, root, json.dumps(record).encode())

    def test_round_trip_and_integrity_of_prior_build(self) -> None:
        self.update._switch(self.change, self.stage, self.service)
        self.assertEqual((self.build.prefix / "bin/php").read_bytes(), b"new")
        saved, prior = self.revisions.previous_revision(self.build, self.build.receipt.read_bytes())
        self.assertEqual(prior, self.origin)
        undo = replace(self.change, origin=self.target, target=self.origin, archive=None, legacy=False)
        self.update._switch(undo, saved, self.service)
        self.assertEqual((self.build.prefix / "sbin/php-fpm").read_bytes(), b"old")
        self.assertEqual(self.ini.read_bytes(), b"keep this")
        self.assertEqual(self.service.restart.call_count, 2)
        (self.build.payload(self.target.identity) / "lib/extra").write_bytes(b"unexpected module")
        with self.assertRaisesRegex(self.update.ManagedInstallError, "receipt_check"):
            self.revisions.prepare_store(self.build, self.stage, self.target)

    def _patch_baseline(self) -> None:
        old = self.inventory.managed_php("8.2.36")
        self.assertEqual(old.prefix, self.build.prefix)
        self.assertEqual(old.unit, self.build.unit)
        data = json.loads(self.origin.receipt)
        data["version"] = old.version
        self.origin = self.revisions.revision(old, old.prefix, json.dumps(data).encode())
        self.build.receipt.write_bytes(self.origin.receipt)
        self.change = replace(self.change, origin=self.origin,
                              receipt=replace(self.change.receipt, data=self.origin.receipt))
        self.update.snapshot_managed_path.return_value = self.change.receipt

    def test_manual_rollback_uses_original_profile_and_records_opposite_target(self) -> None:
        self._patch_baseline()
        self.update._switch(self.change, self.stage, self.service)
        raw = self.build.receipt.read_bytes()
        saved, old = self.revisions.previous_revision(self.build, raw)
        self.assertEqual(old.profile.version, "8.2.36")
        self.installed.return_value = (old.build,)
        undo = replace(self.change, origin=self.target, target=old, archive=None, legacy=False,
                       receipt=replace(self.change.receipt, data=raw))
        self.update.snapshot_managed_path.return_value = undo.receipt
        self.update._switch(undo, saved, self.service)
        self.assertEqual([call.args[0].profile.version for call in self.check.call_args_list],
                         ["8.2.36", "8.2.37", "8.2.37", "8.2.36"])
        self.assertEqual([call.args[0].build.version for call in self.cli.call_args_list],
                         ["8.2.37", "8.2.36"])
        self.assertEqual(self.build.current.readlink(), self.build.payload(old.identity))
        restored = json.loads(self.build.receipt.read_bytes())
        self.assertEqual((restored["version"], restored["previous"]["version"]), ("8.2.36", "8.2.37"))
        self.assertNotIn("previous", restored["previous"])
        self.assertEqual(self.ini.read_bytes(), b"keep this")

    def test_failed_patch_update_checks_web_with_old_profile(self) -> None:
        self._patch_baseline()
        self.installed.return_value = (self.origin.build,)
        self.check.side_effect = [123, self.update.ManagedInstallError("web_probe", "HTTP 503"), 125]
        with self.assertRaisesRegex(self.update.ManagedInstallError, "restored"):
            self.update._switch(self.change, self.stage, self.service)
        self.assertEqual([call.args[0].profile.version for call in self.check.call_args_list],
                         ["8.2.36", "8.2.37", "8.2.36"])
        self.assertEqual(self.build.receipt.read_bytes(), self.origin.receipt)
        self.assertEqual(self.ini.read_bytes(), b"keep this")

    def test_failed_manual_rollback_restores_newer_build(self) -> None:
        self._patch_baseline()
        self.update._switch(self.change, self.stage, self.service)
        raw = self.build.receipt.read_bytes()
        saved, prior = self.revisions.previous_revision(self.build, raw)
        undo = replace(self.change, origin=self.target, target=prior, archive=None, legacy=False,
                       receipt=replace(self.change.receipt, data=raw))
        self.update.snapshot_managed_path.return_value = undo.receipt
        self.check.side_effect = [123, self.update.ManagedInstallError("web_probe"), 125]
        with self.assertRaisesRegex(self.update.ManagedInstallError, "restored"):
            self.update._switch(undo, saved, self.service)
        self.assertEqual(self.check.call_args.args[0].profile.version, "8.2.37")
        self.assertEqual(self.build.receipt.read_bytes(), raw)
        self.assertEqual(self.build.current.readlink(), self.build.payload(self.target.identity))

    def test_unrelated_or_unknown_previous_patch_cannot_be_activated(self) -> None:
        self.update._switch(self.change, self.stage, self.service)
        data = json.loads(self.build.receipt.read_bytes())
        for bad in ("8.6.1", "8.2.999", "8.2.37/..", None):
            data["previous"]["version"] = bad
            with self.subTest(bad=bad), self.assertRaises(self.update.ManagedInstallError):
                self.revisions.previous_revision(self.build, json.dumps(data).encode())
        self.assertEqual(self.service.restart.call_count, 1)

    def test_http_failure_restores_legacy_runtime_and_original_receipt(self) -> None:
        self.check.side_effect = [123, self.update.ManagedInstallError("web_probe", "HTTP 503"), 125]
        with self.assertRaisesRegex(self.update.ManagedInstallError, "restored") as caught:
            self.update._switch(self.change, self.stage, self.service)
        self.assertIn("503", caught.exception.detail)
        self.assertEqual(self.service.restart.call_count, 2)
        self.assertFalse(os.path.lexists(self.build.current))
        self.assertFalse((self.build.prefix / "bin").is_symlink())
        self.assertEqual((self.build.prefix / "bin/php").read_bytes(), b"old")
        self.assertEqual(self.build.receipt.read_bytes(), self.origin.receipt)

    def test_incomplete_rollback_is_reported(self) -> None:
        self.service.restart.return_value = False
        with self.assertRaisesRegex(self.update.ManagedInstallError, "rollback_incomplete"):
            self.update._switch(self.change, self.stage, self.service)

    def test_reject_stale_plan_before_publication(self) -> None:
        @contextmanager
        def recheck(*args: object) -> Iterator[tuple[object, Path, Mock]]:
            yield replace(self.change, pid=999), self.stage, self.service

        with patch.object(self.update, "target_managed", return_value=self.plan), \
                patch.object(self.update, "_review", recheck), \
                self.assertRaisesRegex(self.update.ManagedInstallError, "plan_changed"):
            self.update.apply_change(self.change)
        self.service.restart.assert_not_called()
        self.assertFalse(os.path.lexists(self.build.current))

    def test_wrong_link_is_not_accepted(self) -> None:
        self.update._switch(self.change, self.stage, self.service)
        self.build.current.unlink()
        self.build.current.symlink_to(self.tmp)
        with self.assertRaises(ValueError):
            self.inventory.runtime_root(self.build, self.target.identity)


class HealthTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Linux PHP service")
    def test_fpm_patch_must_match_even_without_web_probe(self) -> None:
        from libs.app.php_manager.managed_health import ManagedInstallError, _check_fpm_version
        from libs.app.php_manager.managed_install import compatible_php82

        plan = compatible_php82(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"))
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"PHP 8.2.36 (fpm-fcgi)"
            with self.assertRaisesRegex(ManagedInstallError, "fpm_version"):
                _check_fpm_version(plan, Path("php-fpm"))
            run.return_value.stdout = b"PHP 8.2.37 (fpm-fcgi) (built: test)"
            _check_fpm_version(plan, Path("php-fpm"))

    @unittest.skipIf(os.name == "nt", "Linux PHP service")
    def test_loopback_probe_rejects_external_url_and_wrong_worker(self) -> None:
        from libs.app.php_manager.managed_health import ManagedInstallError, WebProbe
        from libs.app.php_manager.managed_install import compatible_php82

        plan = compatible_php82(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"))
        for bad in ("http://example.test/a.php", "host:80/a.php", "a.test/../a.php",
                    "a.test/a.php?x=1", "a.test/a.php\r\nCookie: bad"):
            with self.assertRaisesRegex(ManagedInstallError, "probe_input"):
                WebProbe.parse(bad)
        self.assertIsNone(WebProbe.parse(""))
        probe = WebProbe.parse("example.test/status.php")
        assert probe is not None
        with patch("http.client.HTTPConnection") as http, patch.object(Path, "read_text", return_value="PPid:\t56\n"):
            response = http.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps(dict(
                version="8.2.37", sapi="fpm-fcgi", pid=60, apcu="5.1.28", cache=True,
            )).encode()
            probe.verify(plan, 56)
            http.assert_called_once_with("127.0.0.1", 80, timeout=5)
            with self.assertRaisesRegex(ManagedInstallError, "web_probe"):
                probe.verify(plan, 57)
