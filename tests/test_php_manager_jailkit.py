"""Owned Jailkit blocks and ISPConfig CLI proposals. All paths are disposable."""

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.JBLibs import managed_fs
from libs.app.php_manager import ispconfig_form as panel
from libs.app.php_manager import managed_inventory as inventory
from libs.app.php_manager import managed_jailkit as jk
from libs.app.php_manager import managed_modules as modules
from libs.app.php_manager.managed_install import ManagedInstallError


@unittest.skipUnless(os.name == "posix", "Jailkit requires POSIX")
class JailkitTests(unittest.TestCase):
    def setUp(self) -> None:
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.root.chmod(0o711)
        self.config = self.root / "jk_init.ini"
        self.original = b"# retain without reformatting\r\n[php8_4]\r\npaths = /usr/bin/php8.4\r\n"
        self.config.write_bytes(self.original)
        self.config.chmod(0o640)
        self.start(jk, "JAILKIT", self.config)
        self.start(panel, "_JAILKIT", self.config)
        self.start(inventory, "_RECORDS", self.root)
        self.start(inventory, "_PREFIX_ROOT", self.root)
        self.start(jk, "_protected", lambda p, mode: not p.is_symlink() and p.is_file())
        self.start(modules, "_protected", jk._protected)
        if os.getuid():
            for method in ("ensure_managed_file", "ensure_managed_directory"):
                def save(*args: Any, original: Any = getattr(managed_fs, method), **kwargs: Any) -> bool:
                    return original(*args, **dict(kwargs, uid=os.getuid(), gid=os.getgid()))
                self.start(jk, method, save)
            def snapshot(path: Path, **kwargs: Any) -> managed_fs.ManagedPathSnapshot:
                original = managed_fs.snapshot_managed_path(path, **kwargs)
                return replace(original, uid=0) if path.parent.name == "jailkit-backups" else original

            self.start(jk, "snapshot_managed_path", snapshot)
        self.builds = tuple(self.build(v) for v in ("8.2.37", "8.3.38", "8.4.29", "8.5.14", "8.6.1"))
        self.start(jk, "read_managed_builds", lambda: self.builds)

    def start(self, obj: object, key: str, value: object) -> object:
        mocked = patch.object(obj, key, value)
        self.addCleanup(mocked.stop)
        return mocked.start()

    def build(self, version: str) -> inventory.ManagedPhp:
        build = inventory.managed_php(version)
        for file in ("bin/php", "etc/php.ini", "etc/php-fpm.conf", "etc/php-fpm.d/www.conf", "etc/php.ini.bak"):
            target = build.prefix / file
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"fixture")
        (build.prefix / "bin/php").chmod(0o755)
        if build.opcache_module:
            target = build.prefix / build.opcache_module
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"opcache")
        for path in build.prefix.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
            elif path.name != "php":
                path.chmod(0o644)
        build.prefix.chmod(0o755)
        return build

    def test_bulk_repair_is_atomic_idempotent_and_removes_only_owned_section(self) -> None:
        plan = jk.review_jailkit()
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(len(plan.entries), 5)
        jk.apply_jailkit(plan)
        self.assertEqual(plan.backup.read_bytes(), self.original)
        self.assertEqual(plan.backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.assertTrue(plan.payload.startswith(self.original))
        self.assertNotIn(b"php-fpm", plan.payload)
        self.assertNotIn(b".bak", plan.payload)
        self.assertIn(b"opcache.so", plan.payload)
        self.assertEqual(panel._jailkit_sections("/usr/bin/php8.4"), ("php8_4",))
        for build in self.builds:
            self.assertEqual(panel._jailkit_sections(str(build.prefix / "bin/php")), (jk.section_name(build.series),))
        current = jk.review_jailkit()
        self.assertFalse(any(row.changed for row in current.entries))
        with patch.object(jk, "ensure_managed_file") as write:
            jk.apply_jailkit(current)
            write.assert_not_called()
        for build in self.builds:
            jk.sync_slot(build, remove=True)
        self.assertEqual(self.config.read_bytes(), self.original)

    def test_unterminated_foreign_file_survives_add_remove_in_arbitrary_order(self) -> None:
        original = self.original.rstrip(b"\r\n")
        self.config.write_bytes(original)
        jk.apply_jailkit(jk.review_jailkit())
        self.assertTrue(self.config.read_bytes().endswith(original))
        self.assertFalse(any(row.changed for row in jk.review_jailkit().entries))
        for index in (2, 1, 4, 0, 3):
            jk.sync_slot(self.builds[index], remove=True)
        self.assertEqual(self.config.read_bytes(), original)

    def test_symlinked_build_update_and_rollback_keep_stable_cli(self) -> None:
        build = self.builds[0]
        cli = build.prefix / "bin/php"
        ini = build.prefix / "etc/php.ini"
        ini.chmod(0o600)
        first = build.payload("a" * 64)
        first.mkdir(parents=True)
        (build.prefix / "bin").rename(first / "bin")
        (build.prefix / "bin").symlink_to("current/bin")
        build.current.symlink_to(first)
        jk.sync_slot(build)
        before = self.config.read_bytes()
        self.assertNotIn(b"php.ini", before)
        self.assertIn(b"includesections = phpsys_php82_links", before)
        self.assertIn(str(first / "bin/php").encode(), before)
        self.assertEqual(panel._jailkit_sections(str(cli)), ("phpsys_php82",))
        second = build.payload("b" * 64)
        (second / "bin").mkdir(parents=True)
        (second / "bin/php").write_bytes(b"new")
        (second / "bin/php").chmod(0o755)
        build.current.unlink()
        build.current.symlink_to(second)
        self.assertEqual(panel._jailkit_sections(str(cli)), ())
        jk.sync_slot(build)
        self.assertNotIn(str(first).encode(), self.config.read_bytes())
        build.current.unlink()
        build.current.symlink_to(first)
        jk.sync_slot(build)
        self.assertEqual(self.config.read_bytes(), before)

    def test_active_modules_only_and_manifest_digest_checked(self) -> None:
        build = self.builds[2]
        config = build.prefix / "etc"
        folder = config / "sysapps-modules"
        folder.mkdir(mode=0o755)
        module = folder / "xdebug.so"
        module.write_bytes(b"checked")
        digest = hashlib.sha256(module.read_bytes()).hexdigest()
        manifest = {"files": {"xdebug": digest}, "requested": ["xdebug"]}
        (folder / "manifest.json").write_text(json.dumps(manifest))
        (folder / "other.so").touch()
        jk.sync_slot(build)
        before = self.config.read_bytes()
        self.assertIn(b"/xdebug.so", before)
        self.assertNotIn(b"other.so", before)
        (config / "php.ini").write_bytes(b"; SysApps selection base sysapps-modules\n")
        jk.sync_slot(build)
        self.assertNotIn(b"xdebug.so", self.config.read_bytes())
        (config / "php.ini").write_bytes(b"; SysApps selection sysapps-modules base\n")
        jk.sync_slot(build)
        self.assertEqual(self.config.read_bytes(), before)
        module.write_bytes(b"changed")
        with self.assertRaisesRegex(ManagedInstallError, "module_changed"):
            jk.sync_slot(build)
        self.assertEqual(self.config.read_bytes(), before)

    def test_standalone_without_jailkit_does_not_create_configuration(self) -> None:
        self.config.unlink()
        self.assertIsNone(jk.review_jailkit())
        jk.sync_slot(self.builds[0])
        self.assertFalse(self.config.exists())

    def test_no_overwrite_when_foreign_tampered_duplicate_or_stale(self) -> None:
        plan = jk.review_jailkit()
        for data in (self.original + b"[phpsys_php82]\npaths = /custom\n",
                     self.original + b"[phpsys_php82_links]\n",
                     self.original + b"[php8_4]\n",
                     plan.payload.replace(b"CLI", b"edited", 1),
                     plan.payload.replace(b"# END", b"# lost", 1),
                     plan.payload + b"paths_extra = /other\n"):
            self.config.write_bytes(data)
            with self.assertRaisesRegex(ManagedInstallError, "jailkit_conflict"):
                jk.review_jailkit()
            self.assertEqual(self.config.read_bytes(), data)
        self.config.write_bytes(self.original + b"# other writer\n")
        with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
            jk.apply_jailkit(plan)
        self.assertFalse(plan.backup.exists())

    def test_failure_after_replace_restores_original(self) -> None:
        plan = jk.review_jailkit()
        save = jk.ensure_managed_file

        def interrupted(path: Path, *args: Any, **kwargs: Any) -> bool:
            result = save(path, *args, **kwargs)
            if path == self.config:
                raise OSError("injected post-replace failure")
            return result

        with patch.object(jk, "ensure_managed_file", side_effect=interrupted):
            with self.assertRaises(OSError):
                jk.apply_jailkit(plan)
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertEqual(plan.backup.read_bytes(), self.original)

    def test_form_and_export_preselect_verified_section_and_report_wrong_assignment(self) -> None:
        build = self.builds[2]
        jk.sync_slot(build)
        view = SimpleNamespace(fields={"php_cli_binary": str(build.prefix / "bin/php"),
                                       "php_fpm_init_script": build.unit}, managed=True, series="8.4")
        match = SimpleNamespace(observed=None, state="not_registered")
        usage = SimpleNamespace(installation=view, registration=match, ispconfig_state="confirmed-present",
                                ispconfig_webs=None)
        with patch.object(panel, "_panel", return_value=(None, (), None)), patch.object(panel, "_identity", return_value="uuid"):
            form = panel.registration_form(usage)
            self.assertEqual(form.export()["form"]["php_jk_section"], "phpsys_php84")
            from libs.app.menus.app_45_php_manager import menu as ui
            self.assertEqual(sum(ui.TXT_PHP_ISP_NO_CGI in line for line in ui._registration_lines(form)), 2)
            self.assertIsNone(form.export()["form"]["php_fastcgi_binary"])
            self.assertIsNone(form.record_id)
            self.assertEqual(form.export()["registration_action"], "panel_only")
        with patch.object(panel, "_panel", return_value=(None, (), ["custom", "0", "100", "php8_4"])):
            self.assertIn("php_jk_section", panel.registration_form(usage).differences)

    def test_symlink_or_unreadable_cli_cannot_extend_a_jail(self) -> None:
        build = self.builds[-1]
        cli = build.prefix / "bin/php"
        cli.chmod(0o700)
        with self.assertRaisesRegex(ManagedInstallError, "jailkit_conflict"):
            jk.review_jailkit()
        cli.chmod(0o755)
        self.config.unlink()
        self.config.symlink_to(cli)
        with self.assertRaisesRegex(ManagedInstallError, "jailkit_conflict"):
            jk.sync_slot(build)
        self.assertEqual(cli.read_bytes(), b"fixture")

    def test_menu_requires_a_fresh_plan_and_reports_an_unchanged_run(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as ui
        with patch.object(ui, "printBlock"), patch.object(ui, "confirm", return_value=True) as consent:
            instance = ui.menu()
            self.assertTrue(instance._jailkit(None).ok)
            self.assertTrue(instance._jailkit(None).ok)
            consent.assert_called_once()
            self.assertFalse(any(row.changed for row in jk.review_jailkit().entries))

    def test_cancel_does_not_write(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as ui
        with patch.object(ui, "printBlock"), patch.object(ui, "confirm", return_value=False), \
                patch.object(ui, "apply_jailkit") as apply:
            ui.menu()._jailkit(None)
            apply.assert_not_called()
        self.assertEqual(self.config.read_bytes(), self.original)
