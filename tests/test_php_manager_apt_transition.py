"""APT 8.2 transition contract without a host PHP or a running systemd."""

from contextlib import contextmanager, ExitStack
from dataclasses import replace
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot
from libs.app.php_manager import apt_runtime as runtime, apt_transition as txn
from libs.app.php_manager.apt_review import AptTransaction, apply_reviewed_transaction
from libs.app.php_manager.managed_health import WebProbe
from libs.app.php_manager.managed_install import ManagedInstallError


class AptRuntimeTests(unittest.TestCase):
    def test_select_shared_extensions_in_ini_order_keep_local_settings(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for name in ("opcache", "ldap", "gd"):
                (folder / (name + ".so")).touch()
            text = runtime._compose_ini(
                "extension_dir=/usr/lib/php/20220829\nextension=pdo.so\nzend_extension=opcache.so\n"
                "memory_limit=192M\nextension=ldap.so\nextension=gd.so ; enabled\n",
                ("pdo", "zend opcache", "gd", "ldap", "sodium", "pcntl"), ("pdo",), folder,
            )
            self.assertEqual(text.splitlines(), [
                "extension=pcntl.so", "extension=sodium.so", "zend_extension=opcache.so",
                "memory_limit=192M", "extension=ldap.so", "extension=gd.so",
            ])
            self.assertNotIn("pcntl", runtime._compose_ini("", ("sodium",), (), folder))

    def test_unknown_absolute_or_duplicate_loaders_fail_closed(self):
        for directive in ("extension=/tmp/a.so", "extension=../../a.so",
                          "extension=pdo.so\nextension=pdo.so", "extension=other.so"):
            with self.subTest(directive), self.assertRaises(ManagedInstallError):
                runtime._compose_ini(directive, ("pdo", "other"), ("pdo",), Path("/no/modules"))

    def test_pecl_needs_installed_versioned_owner_and_clean_package(self):
        with patch.object(runtime, "_installed_dpkg_package", return_value=SimpleNamespace(package="php8.2-redis")), \
                patch.object(runtime, "_protected", return_value=True), patch.object(Path, "is_file", return_value=True), \
                patch.object(runtime.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stderr=b"", stdout=b"??5??????   /usr/lib/php/20220829/redis.so\n")), \
                patch.object(runtime.shutil, "copyfile") as copy:
            with self.assertRaisesRegex(ManagedInstallError, "apt_modules"):
                runtime._pecl("redis", Path("redis.so"))
            copy.assert_not_called()

    def test_equal_counts_cannot_replace_one_fpm_module(self):
        source = runtime.Runtime("8.2.30", ("redis",), ("gd", "sodium"), ("a", "b"))
        target = replace(source, version="8.2.37", fpm=("gd", "apcu"))
        with self.assertRaisesRegex(ManagedInstallError, "apt_modules") as raised:
            target.require(source)
        self.assertIn("fpm: sodium", raised.exception.detail)
        replace(target, fpm=(*source.fpm, "apcu")).require(source)

    def test_startup_warning_even_with_exit_zero_is_fatal(self):
        with patch.object(runtime.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stderr=b"", stdout=b"\nWarning: PHP Startup: Unable to load module")):
            with self.assertRaisesRegex(ManagedInstallError, "apt_runtime"):
                runtime._php(runtime.APT_CLI, "-m")

    def test_probe_demands_exact_modules_and_worker_of_this_master(self):
        probe = WebProbe("test.local", "/probe.php")
        data = {"pid": 20, "sapi": "fpm-fcgi", "version": "8.2.30", "modules": ["Core", "gd"]}
        with patch("http.client.HTTPConnection") as client, patch.object(Path, "read_text", return_value="PPid:\t7\n"):
            reply = client.return_value.getresponse.return_value
            reply.status = 200
            reply.read.return_value = json.dumps(data).encode()
            probe.verify_runtime("8.2.30", 7, None, ("core", "gd"))
            for pid, modules in ((8, ("core", "gd")), (7, ("core", "ldap"))):
                with self.assertRaisesRegex(ManagedInstallError, "web_probe"):
                    probe.verify_runtime("8.2.30", pid, None, modules)

    def test_apt_apply_does_not_change_rollback_packages(self):
        with patch.object(txn, "transition_present", return_value=True), \
                patch("os.geteuid", return_value=0), patch.object(runtime.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "Restore"):
                apply_reviewed_transaction(AptTransaction("8.2", (), (), (), ()), Mock())
            run.assert_not_called()


class SwitchTests(unittest.TestCase):
    def setUp(self):
        before = runtime.Runtime("8.2.30", ("redis",), ("redis",), ("a", "b"))
        self.base = txn.Baseline(before, (("php8.2-cli", "8.2.30"),), (), ("/run/a.sock",),
                                 ("site.test",), 1, True, 9)
        self.build = txn.BUILDS / ("f" * 64)
        self.transfer = txn.Transfer(Path("/input.zip"), WebProbe("site.test", "/ok.php"), self.base,
                                     replace(before, version="8.2.37"), self.build, txn.DISTRIBUTION, 20)
        self.service = Mock()
        self.service.status.return_value = SimpleNamespace(MainPID=20, FragmentPath="/unit")
        stack = ExitStack()
        self.addCleanup(stack.close)
        for name in ("_prepare", "_check_override", "snapshot_managed_path", "_pointer",
                     "publish_link", "restore_managed_path", "_restart", "ensure_managed_file", "_configuration"):
            setattr(self, name, stack.enter_context(patch.object(txn, name)))
        self._configuration.return_value = ()
        self.snapshot_managed_path.return_value = ManagedPathSnapshot(txn.DROPIN, "missing")
        self._pointer.return_value = txn.DISTRIBUTION

    def switch(self, change=None):
        txn._switch(change or self.transfer, self.build, self.service)

    def test_two_directions_and_no_apt_or_ispconfig_writes(self):
        self.switch()
        self.publish_link.assert_called_once_with(txn.CURRENT, self.build)
        self.assertEqual(self.ensure_managed_file.call_args.args[0], txn.DROPIN)
        self.assertIn(str(txn.POOL_CONFIG).encode(), self.ensure_managed_file.call_args.args[1])
        self._restart.assert_called_once_with(self.service, self.transfer, True)
        back = self.backward()
        self.switch(back)
        self.publish_link.assert_called_with(txn.CURRENT, txn.DISTRIBUTION)
        self._restart.assert_called_with(self.service, back, False)

    def backward(self):
        self._pointer.return_value = self.build
        self.snapshot_managed_path.return_value = ManagedPathSnapshot(
            txn.DROPIN, "file", data=txn._override(self.build.name))
        return replace(self.transfer, archive=None, previous=self.build)

    def test_http_failure_restores_and_verifies_original(self):
        self._restart.side_effect = [ManagedInstallError("web_probe", "HTTP 503"), None]
        with self.assertRaisesRegex(ManagedInstallError, "restored") as raised:
            self.switch()
        self.assertIn("HTTP 503", raised.exception.detail)
        self.assertEqual([c.args[2] for c in self._restart.call_args_list], [True, False])
        self.restore_managed_path.assert_called_once_with(self.snapshot_managed_path.return_value)
        self.publish_link.assert_called_with(txn.CURRENT, txn.DISTRIBUTION)

    def test_failed_manual_return_reactivates_managed_build(self):
        self._restart.side_effect = [OSError(), None]
        with self.assertRaisesRegex(ManagedInstallError, "restored"):
            self.switch(self.backward())
        self.publish_link.assert_called_with(txn.CURRENT, self.build)
        self.restore_managed_path.assert_called_with(self.snapshot_managed_path.return_value)
        self.assertEqual([c.args[2] for c in self._restart.call_args_list], [False, True])

    def test_restore_failure_not_reported_as_success(self):
        self._restart.side_effect = OSError()
        with self.assertRaisesRegex(ManagedInstallError, "rollback_incomplete"):
            self.switch()

    def test_config_drift_or_foreign_override_blocks_publication(self):
        self._configuration.return_value = (("php.ini", "changed"),)
        with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
            self.switch()
        self._configuration.return_value = ()
        self.snapshot_managed_path.return_value = ManagedPathSnapshot(txn.DROPIN, "file", data=b"foreign")
        with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
            self.switch()
        self.publish_link.assert_not_called()
        self._restart.assert_not_called()

    def test_recheck_under_lock_rejects_changed_web_assignment(self):
        @contextmanager
        def altered(*args):
            yield replace(self.transfer, baseline=replace(self.base, websites=("extra.test",))), self.build, self.service

        with tempfile.TemporaryDirectory() as folder, patch.object(txn, "CONFIG", Path(folder)), \
                patch.object(txn, "_review", altered), self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
            txn.apply_transfer(self.transfer)
        self._prepare.assert_not_called()
