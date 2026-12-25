"""PHP 8.2 retirement, repository and recovery boundaries without changing a host."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot
from libs.app.php_manager import apt_sources as sources, apt_archive as archive, apt_retirement as txn
from libs.app.php_manager.managed_install import ManagedInstallError
from libs.app.php_manager.managed_health import WebProbe


class PhpSourcesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.source = sources.PhpSource(
            Path("/etc/apt/sources.list.d/php.list"), "http://ppa.launchpad.net/ondrej/php/ubuntu", "focal", False,
        )
        self.line = f"deb {self.source.uri} focal main\n".encode()
        self.snapshot = ManagedPathSnapshot(self.source.path, "file", 0o644, 0, 0, self.line)
        self.backup = ManagedPathSnapshot(Path("/backup/php.list"), "missing")
        self.plan = sources.SourcePlan(self.source, self.snapshot, self.backup,
                                       sources.SourceState.MISSING, WebProbe("test", "/ok.php"), "build")

    def test_only_single_known_repository_and_suite(self) -> None:
        path = self.source.path
        self.assertEqual(sources._parse(path, b"# old\n" + self.line), (self.source.uri, "focal"))
        self.assertEqual(sources._disabled(path, self.line), b"# " + self.line)
        for raw in (self.line + b"deb https://elsewhere/ubuntu focal main\n",
                    self.line + self.line.replace(b"focal", b"noble"),
                    self.line.replace(b"deb ", b"deb [trusted=yes] "),
                    self.line.replace(b".net/", b".net.example/"), b"# " + self.line):
            self.assertIsNone(sources._parse(path, raw))

    def test_deb822_inline_key_and_mixed_file(self) -> None:
        path = self.source.path.with_suffix(".sources")
        raw = (b"Types: deb\nURIs: https://packages.sury.org/php/\nSuites: bookworm\n"
               b"Components: main\nSigned-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n test\n")
        self.assertEqual(sources._parse(path, raw), ("https://packages.sury.org/php/", "bookworm"))
        self.assertIsNone(sources._parse(path, raw + b"\n" + raw))
        self.assertIsNone(sources._parse(path, b"Enabled: no\n" + raw))
        self.assertEqual(sources._disabled(path, b"Enabled: Yes\n" + raw), b"Enabled: no\n" + raw)

    def test_release_must_be_missing_at_this_exact_url(self) -> None:
        error = f"E: The repository '{self.source.uri} focal Release' does not have a Release file."
        self.assertEqual(sources._classify(self.source, 100, "  404 Not Found\n" + error),
                         sources.SourceState.MISSING)
        self.assertEqual(sources._classify(self.source, 0, "Hit: 1"), sources.SourceState.AVAILABLE)
        for other in ("  404 Not Found", "Err: temporary failure", "E: bad signature", error,
                      "  404 Not Found\n" + error.replace("focal", "noble")):
            self.assertEqual(sources._classify(self.source, 100, other), sources.SourceState.UNKNOWN)

    def test_recovered_or_changed_source_never_disabled(self) -> None:
        for revised in (replace(self.plan, state=sources.SourceState.AVAILABLE),
                        replace(self.plan, snapshot=replace(self.snapshot, data=b"other"))):
            with patch("libs.app.php_manager.apt_transition.retirement_lock", return_value=nullcontext()), \
                    patch.object(sources, "review_source", return_value=revised), \
                    patch.object(sources, "ensure_managed_file") as write, \
                    self.assertRaisesRegex(ManagedInstallError, "source_changed"):
                sources.apply_source(self.plan)
            write.assert_not_called()

    def test_offline_source_restore_requires_exact_disabled_copy(self) -> None:
        saved = replace(self.snapshot, mode=0o600, path=self.backup.path)
        disabled = replace(self.snapshot, data=b"# " + self.line)
        with patch.object(sources, "_protected", return_value=True), \
                patch.object(sources, "_backup", return_value=saved), \
                patch.object(sources, "snapshot_managed_path", return_value=disabled) as read:
            self.assertTrue(sources._identify(self.source.path)[0].restore)
            read.return_value = replace(disabled, data=disabled.data + b"# external edit\n")
            with self.assertRaisesRegex(ManagedInstallError, "source_changed"):
                sources._identify(self.source.path)


class RetirementTest(unittest.TestCase):
    packages = (("php8.2-cli", "8.2.30"), ("php8.2-fpm", "8.2.30"))

    def setUp(self) -> None:
        self.probe = WebProbe("test", "/ok.php")
        self.plan = txn.Retirement(Path("/build"), SimpleNamespace(packages=self.packages),
                                   Mock(), self.probe, 123)
        self.saved = archive.Archive("a" * 64, self.packages)

    def test_package_scope_and_list(self) -> None:
        self.assertEqual(archive._list(self.packages), b"php8.2-cli\t8.2.30\nphp8.2-fpm\t8.2.30\n")
        for extra in ("php8.3-cli", "php8.2-cli", "php8.2*", "php-common", "--purge"):
            with self.assertRaisesRegex(ManagedInstallError, "apt_package_set"):
                archive._names((*self.packages, (extra, "1")))

    def test_no_dpkg_on_tamper_or_foreign_version(self) -> None:
        with patch.object(archive, "_fingerprint", return_value="b" * 64), \
                patch.object(archive, "_command") as run:
            with self.assertRaisesRegex(ManagedInstallError, "apt_archive"):
                archive.restore_packages(self.saved)
            run.assert_not_called()
        with patch.object(archive.Archive, "files", return_value=("/backup/cli.deb",)), \
                patch.object(archive, "read_apt_series", return_value=SimpleNamespace(
                    installed={"php8.2-cli": "changed"})), patch.object(archive, "_command") as run:
            with self.assertRaisesRegex(ManagedInstallError, "apt_package_set"):
                archive.restore_packages(self.saved)
            run.assert_not_called()

    def test_header_drift_and_missing_site_proof(self) -> None:
        with patch.object(txn, "retirement_lock", return_value=nullcontext()), \
                patch.object(txn, "review_retirement", return_value=replace(self.plan, pid=456)), \
                patch.object(txn, "_retire") as remove:
            with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                txn.apply_retirement(self.plan)
            remove.assert_not_called()
        with self.assertRaisesRegex(ManagedInstallError, "probe_input"):
            txn.verify_destination(None)

    def test_assigned_or_unknown_cgi_and_fpm_block_removal(self) -> None:
        for counts in ((0, 1), (None, 0), (1, 0), (0, None)):
            usage = SimpleNamespace(installation=SimpleNamespace(series="8.2", managed=False),
                                    ispconfig_webs_for=Mock(side_effect=counts), apache_vhosts=0)
            with patch.object(txn, "discover_php"), \
                    patch.object(txn, "read_installation_usage", return_value=[usage]), \
                    self.assertRaisesRegex(ManagedInstallError, "apt_in_use"):
                txn._unused()

    def test_verify_before_removal_and_automatic_recovery_after(self) -> None:
        for failing in ("_detach", "_verified"):
            with ExitStack() as stack:
                methods = {name: stack.enter_context(patch.object(txn, name)) for name in (
                    "archive", "review_retirement", "_save_pools", "_write", "_detach", "remove_packages",
                    "c_service", "_standalone", "_action", "_verified", "_restore",
                )}
                methods["archive"].return_value = self.saved
                methods["review_retirement"].return_value = self.plan
                methods["_save_pools"].return_value = "pools"
                methods[failing].side_effect = ManagedInstallError("web_probe")
                with self.assertRaisesRegex(ManagedInstallError, "restored"):
                    txn._retire(self.plan)
                self.assertEqual(methods["remove_packages"].called, failing == "_verified")
                methods["_restore"].assert_called_once_with(
                    replace(self.plan, backup=self.saved, pools_hash="pools"), failing == "_verified",
                )

    def test_changed_plan_after_archiving_never_touches_service(self) -> None:
        with patch.object(txn, "archive", return_value=self.saved), \
                patch.object(txn, "review_retirement", return_value=replace(self.plan, pid=1)), \
                patch.object(txn, "_save_pools") as save:
            with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                txn._retire(self.plan)
            save.assert_not_called()
