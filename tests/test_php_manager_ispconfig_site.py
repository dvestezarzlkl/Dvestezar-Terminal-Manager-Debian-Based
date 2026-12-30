"""Single-vhost API contract and guarded undo. No network, installation or root access."""

from contextlib import nullcontext
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot
from libs.app.php_manager import ispconfig_site as switch
from libs.app.php_manager.ispconfig_api import ApiSettings, ISPConfigApiError
from libs.app.php_manager.ispconfig_inventory import Website
from libs.app.php_manager.managed_install import ManagedInstallError
from libs.app.php_manager.managed_inventory import managed_php


class SiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.site = Website(3, "one.test", "vhost", True, "php-fpm", 13)
        self.state = switch.SiteState(self.site, 1, "web3", "client0", "a" * 64, 5, "", True, False)
        self.builds = {i: switch.SiteRuntime(managed_php(v), i, "host", f"slot-{i}", str(i) * 32)
                       for i, v in ((13, "8.2.37"), (14, "8.6.1"))}
        self.config = ApiSettings("https://panel.test/remote/json.php", "local", "no-export")
        self.saved = ManagedPathSnapshot(Path("/unused/site-3.json"), "missing")
        self.sent: list[int] = []
        self.checked: list[int] = []
        self.fail = ""
        for key, value in {
            "extension_installed": lambda: True, "_settings": lambda: self.config,
            "managed_slot_lock": lambda _: nullcontext(), "_runtimes": lambda *_: self.builds,
            "_receipt": lambda _: self.saved, "_read": lambda *_: self.state,
            "ensure_managed_file": self.save, "restore_managed_path": self.restore,
            "_probe": lambda _: nullcontext(None), "_check": self.check, "_master": lambda _: 10,
            "submit_approved": self.submit,
        }.items():
            mock = patch.object(switch, key, value)
            mock.start()
            self.addCleanup(mock.stop)

    def save(self, path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
        self.assertNotIn(b"no-export", data)
        self.assertEqual((mode, uid, gid), (0o600, 0, 0))
        self.saved = ManagedPathSnapshot(path, "file", mode, uid, gid, data)

    def restore(self, snapshot: ManagedPathSnapshot) -> None:
        self.saved = snapshot

    def submit(self, settings: ApiSettings, job: dict[str, object]) -> dict[str, object]:
        self.assertEqual(settings, self.config)
        self.assertEqual((job["site_id"], job["domain"], job["action"]), (3, "one.test", "site"))
        self.assertEqual(job["source"], self.state.site.registration_id)
        if not job["rollback"]:
            self.assertEqual(json.loads(self.saved.data), job)
        dest = int(str(job["record_id"]))
        self.sent.append(dest)
        if self.fail == "refused":
            raise ISPConfigApiError("api_target_unverified")
        self.state = replace(self.state, site=replace(self.site, registration_id=dest),
                             event=self.state.event + 1, marker=str(job["marker"]),
                             done=not (self.fail == "timeout" and dest == 14),
                             failed=self.fail == "worker" and dest == 14)
        if self.fail == "lost" and dest == 14:
            raise ISPConfigApiError("api_unavailable_or_untrusted")
        if self.fail == "drift":
            self.state = replace(self.state, revision="b" * 64)
        return {"id": 3, "marker": self.state.marker}

    def check(self, state: switch.SiteState, runtime: switch.SiteRuntime, probe: object) -> None:
        self.checked.append(runtime.record_id)
        if self.fail == "preflight" or (runtime.record_id == 14 and self.fail in ("http", "both")):
            raise ManagedInstallError("web_probe")
        if self.fail == "both" and self.sent == [14, 13]:
            raise ManagedInstallError("web_probe")

    def change(self) -> switch.SiteChange:
        return switch.review_site(self.state.site)[0]

    def test_round_trip_with_durable_receipt(self) -> None:
        plan = self.change()
        self.assertNotIn("no-export", repr(plan))
        self.assertFalse(plan.rollback)
        self.assertEqual(switch.apply_site(plan).site.registration_id, 14)
        undo = self.change()
        self.assertTrue(undo.rollback)
        self.assertEqual(switch.apply_site(undo).site, self.site)
        self.assertEqual(self.saved.kind, "missing")
        self.assertEqual(self.checked, [13, 14, 13])

    def test_stale_preview_and_modified_site(self) -> None:
        plan = self.change()
        self.state = replace(self.state, event=6)
        with self.assertRaisesRegex(ISPConfigApiError, "api_conflict"):
            switch.apply_site(plan)
        self.assertFalse(self.sent)
        switch.apply_site(self.change())
        undo = self.change()
        self.state = replace(self.state, marker="", event=8)
        self.assertFalse(self.change().rollback)
        with self.assertRaisesRegex(ISPConfigApiError, "api_conflict"):
            switch.apply_site(undo)
        self.assertEqual(self.sent, [14])

    def test_unsupported_and_unknown_ownership(self) -> None:
        for changes in ({"active": False}, {"php": "cgi"}, {"registration_id": 0}, {"kind": "alias"}):
            with self.assertRaisesRegex(ISPConfigApiError, "api_site_unsupported"):
                switch.review_site(replace(self.site, **changes))
        del self.builds[13]
        with self.assertRaisesRegex(ISPConfigApiError, "api_site_source"):
            self.change()

    def use_package(self, record: int) -> switch.PackagedFpm:
        build = switch.PackagedFpm("8.2", "8.2.30", "php8.2-fpm.service", Path("/usr/sbin/php-fpm8.2"),
                                   "8.2.30-1+deb.sury.org+1", "sury")
        self.builds[record] = replace(self.builds[record], build=build)
        return build

    def test_same_series_package_to_managed_and_back(self) -> None:
        package = self.use_package(14)
        change = self.change()
        self.assertEqual(change.managed_slot, self.builds[13].build)
        switch.apply_site(change)
        receipt = json.loads(self.saved.data)
        self.assertEqual(receipt["package"], {"id": 14, "series": "8.2", "version": package.deb_version})
        undo = self.change()
        self.assertTrue(undo.rollback)
        self.assertEqual(undo.managed_slot, self.builds[13].build)
        self.assertEqual(undo.request("fresh")["package"], receipt["package"])
        self.assertEqual(switch.apply_site(undo).site, self.site)
        self.assertEqual(self.saved.kind, "missing")
        self.assertEqual(self.checked, [13, 14, 13])

    def test_deb_revision_change_invalidates_preview_and_undo(self) -> None:
        package = self.use_package(13)
        switch.apply_site(self.change())
        undo = self.change()
        self.assertTrue(undo.rollback)
        self.builds[13] = replace(self.builds[13], build=replace(package, deb_version="8.2.30-2"))
        self.assertFalse(self.change().rollback)
        with self.assertRaisesRegex(ISPConfigApiError, "api_conflict"):
            switch.apply_site(undo)
        self.assertEqual(self.sent, [14])

    def test_no_package_only_transaction(self) -> None:
        self.use_package(13)
        self.use_package(14)
        with self.assertRaisesRegex(ISPConfigApiError, "api_site_no_target"):
            self.change()
        with self.assertRaisesRegex(ISPConfigApiError, "api_target_unverified"):
            switch.SiteChange(self.state, self.builds[13], self.builds[14], self.config).request("marker")
        self.assertFalse(self.sent)

    def test_automatic_recovery_to_or_from_package(self) -> None:
        for record in (13, 14):
            original = self.builds[record]
            self.use_package(record)
            self.fail = "http"
            with self.subTest(package=record), patch.object(switch.time, "sleep"):
                with self.assertRaisesRegex(ISPConfigApiError, "api_site_restored"):
                    switch.apply_site(self.change())
                self.assertEqual(self.sent[-2:], [14, 13])
                self.assertEqual(self.checked[-1], 13)
                self.assertEqual(self.state.site, self.site)
                self.assertEqual(self.saved.kind, "missing")
            self.builds[record] = original

    def test_only_verified_package_master_and_canonical_route(self) -> None:
        apt = self.use_package(14)
        fields = switch.RegistrationFields("PHP 8.2", "y", 1, 0, 100, None, None, "php8.2-fpm",
                                           "/etc/php/8.2/fpm", "/etc/php/8.2/fpm/pool.d", "/run/php",
                                           "/usr/bin/php8.2", None)
        row = dict(sapi="fpm", status="observed", executed=True, provenance="sury", version="8.2.30",
                   canonical_binary=str(apt.binary), provenance_evidence=[
                       dict(kind="installed_package", source="dpkg", package="php8.2-fpm",
                            installed_version=apt.deb_version, status="install ok installed")])
        view = switch.InstallationView("8.2", ("8.2.30",), [row], [], [])
        service = SimpleNamespace(origin="apt", binary=apt.binary, service=object(), status=object())
        with patch.object(switch, "verify_fpm", return_value=service), \
                patch.object(switch, "running_master", return_value=123) as check:
            self.assertEqual(switch._package(view, fields), apt)
            check.assert_called_once_with(apt.binary, service.service, status=service.status)
            self.assertIsNone(switch._package(view, replace(fields, php_fpm_socket_dir="/run/other")))
            self.assertIsNone(switch._package(replace(view, binaries=[row, row]), fields))
            for invalid in (dict(version="8.2.29"), dict(canonical_binary="/opt/other"),
                            dict(executed=False), dict(provenance_evidence=[])):
                self.assertIsNone(switch._package(replace(view, binaries=[{**row, **invalid}]), fields))
            service.origin = "apt-transition"
            self.assertIsNone(switch._package(view, fields))
            service.origin = "apt"
            check.side_effect = ManagedInstallError("service_start")
            self.assertIsNone(switch._package(view, fields))

    def test_preflight_failure_and_rejection(self) -> None:
        self.fail = "preflight"
        with self.assertRaises(ManagedInstallError):
            switch.apply_site(self.change())
        self.assertFalse(self.sent)
        self.fail = "refused"
        with self.assertRaisesRegex(ISPConfigApiError, "api_site_unchanged"):
            switch.apply_site(self.change())
        self.assertEqual(self.saved.kind, "missing")

    def test_drift_never_undoes_someone_elses_change(self) -> None:
        self.fail = "drift"
        with self.assertRaisesRegex(ISPConfigApiError, "api_site_drift"):
            switch.apply_site(self.change())
        self.assertEqual(self.sent, [14])
        self.assertFalse(self.change().rollback)

    def test_failed_rollback_is_not_success(self) -> None:
        self.fail = "both"
        with self.assertRaisesRegex(ISPConfigApiError, "api_site_recovery"):
            switch.apply_site(self.change())
        self.assertEqual(self.saved.kind, "file")

    def test_worker_http_and_lost_response_restore_only_the_marked_assignment(self) -> None:
        for self.fail in ("worker", "http", "lost", "timeout"):
            with self.subTest(failure=self.fail), patch.object(switch.time, "sleep"), \
                    patch.object(switch.time, "monotonic", side_effect=[0, 160, 165, 330, 340, 500]):
                with self.assertRaisesRegex(ISPConfigApiError, "api_site_restored"):
                    switch.apply_site(self.change())
                self.assertEqual(self.sent[-2:], [14, 13])
                self.assertEqual(self.checked[-1], 13)
                self.assertEqual(self.state.site, self.site)
                self.assertEqual(self.saved.kind, "missing")

    def test_cancel_menu_before_mutation(self) -> None:
        from libs.app.menus.app_45_php_manager import ispconfig_inventory_menu as menu
        view = menu.ISPConfigInventoryMenu(lambda: None, lambda _: menu.onSelReturn())
        with patch.object(menu, "review_site", return_value=(self.change(),)), \
                patch.object(menu, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=self.change()))), \
                patch.object(menu, "printBlock"), patch.object(menu, "confirm", return_value=False), \
                patch.object(menu, "apply_site") as apply:
            view._switch_website(self.site)
        apply.assert_not_called()


@unittest.skipUnless(os.name == "posix", "requires POSIX directory descriptors")
class ProbeTests(unittest.TestCase):
    def test_temporary_loopback_probe_cleaned_on_failure(self) -> None:
        from libs.JBLibs.managed_fs import _open_parent

        state = switch.SiteState(Website(3, "one.test", "vhost", True, "php-fpm", 13), 1,
                                 "web3", "client0", "a" * 64, 5, "", True, False)
        with tempfile.TemporaryDirectory() as root, \
                patch.object(switch, "_open_parent", side_effect=lambda p: _open_parent(Path(root) / p.name)), \
                patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid() or 5)), \
                patch("os.fstat", wraps=os.fstat) as stat:
            original = stat._mock_wraps
            stat.side_effect = lambda fd: SimpleNamespace(st_uid=os.getuid() or 5, st_mode=0o700,
                                                        st_ino=original(fd).st_ino, st_dev=original(fd).st_dev)
            with self.assertRaises(KeyboardInterrupt):
                with switch._probe(state) as probe:
                    script = (Path(root) / probe.path[1:]).read_text()
                    self.assertIn("127.0.0.1", script)
                    self.assertNotIn("phpinfo", script)
                    raise KeyboardInterrupt
            self.assertEqual(list(Path(root).iterdir()), [])
