"""Module-only changes must be reproducible, isolated and reversible."""

from contextlib import nullcontext
from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot, snapshot_managed_path
from libs.app.php_manager import managed_modules as runtime, module_packages as packages, module_update as update
from libs.app.php_manager.extension_templates import EXTENSIONS
from libs.app.php_manager.managed_install import ManagedInstallError, ManagedInstallPlan, compatible_managed, compatible_php82
from libs.app.php_manager.source_builds import module_release


PROFILE = tuple(name for name in EXTENSIONS if name not in ("memcached", "pspell"))


def platform_plan(version: str = "22.04") -> ManagedInstallPlan:
    return compatible_php82(dict(os_id="ubuntu", version_id=version, arch="x86_64"))


class SourceModuleTests(unittest.TestCase):
    def test_exact_target_without_a_php_repository(self) -> None:
        digests = set()
        with patch.object(packages, "_index", side_effect=AssertionError("unexpected APT")):
            for version in ("20.04", "22.04", "24.04"):
                plan = platform_plan(version)
                choice = packages.resolve_modules(plan, PROFILE)
                self.assertEqual(plan.profile.source_extensions, PROFILE)
                self.assertEqual(set(plan.profile.unavailable), {"pspell", "memcached"})
                self.assertEqual(choice.source.ubuntu, version)
                self.assertEqual(choice.source.version, plan.build.version)
                self.assertEqual(len(choice.packages), 16)
                self.assertEqual(set(choice.modules), set(PROFILE) - set(plan.profile.extensions) | {"pdo_pgsql"})
                self.assertEqual(len(choice.requested), 25)
                self.assertIn("xdebug=3.5.3", [row.pin for row in choice.packages])
                self.assertFalse(choice.missing)
                digests.add(choice.source.sha256)
                if version == "22.04":
                    self.assertEqual(plan.release_tag, choice.source.release_tag)
                    self.assertNotEqual(plan.source_commit, "")
                else:
                    self.assertNotEqual(plan.release_tag, choice.source.release_tag)
            self.assertEqual(len(digests), 3)
            with self.assertRaisesRegex(ManagedInstallError, "platform"):
                platform_plan("18.04")

    def test_all_series_share_the_same_complete_profile_without_apt(self) -> None:
        from libs.app.menus.app_45_php_manager.template_menu import module_warnings

        self.assertEqual(module_warnings((("xdebug", "3.5.3"),)), [])
        hashes: set[str] = set()
        with patch.object(packages, "_index", side_effect=AssertionError("unexpected APT")):
            for ubuntu in ("20.04", "22.04", "24.04"):
                for series in ("8.2", "8.3", "8.4", "8.5", "8.6"):
                    with self.subTest(ubuntu=ubuntu, series=series):
                        plan = compatible_managed(dict(os_id="ubuntu", version_id=ubuntu, arch="x86_64"), series)
                        selected = packages.resolve_modules(plan, PROFILE)
                        self.assertEqual(selected.source.ubuntu, ubuntu)
                        self.assertEqual(selected.source.version, plan.build.version)
                        self.assertEqual(plan.profile.source_extensions, PROFILE)
                        self.assertEqual(len(selected.packages), 16)
                        self.assertEqual(len(set(selected.modules)), 17)
                        self.assertEqual(selected.missing, ())
                        versions = {row.name: row.version for row in selected.packages}
                        self.assertEqual(versions["imap"], "1.0.3" if series >= "8.4" else plan.build.version)
                        self.assertEqual(versions["xdebug"], "3.6.0alpha1" if series == "8.6" else "3.5.3")
                        warning = "\n".join(module_warnings(tuple(versions.items())))
                        self.assertIn("xmlrpc 1.0.0RC3", warning)
                        self.assertEqual("igbinary 3.2.17RC1" in warning, series == "8.5")
                        self.assertEqual("igbinary 3.2.18-dev" in warning, series == "8.6")
                        self.assertEqual("xdebug 3.6.0alpha1" in warning, series == "8.6")
                        hashes.add(selected.source.sha256)
        self.assertEqual(len(hashes), 15)

    def test_source_pins_must_match_the_released_kit(self) -> None:
        with patch("libs.app.php_manager.source_builds.recipe_digest", return_value="0" * 64):
            with self.assertRaisesRegex(ValueError, "pinned sources"):
                module_release("8.3.38")

    def test_no_silent_partial_install_or_unverified_fallback(self) -> None:
        plan = platform_plan()
        with patch.object(packages, "_index", return_value={}) as apt:
            missing = packages.resolve_modules(plan, ("pspell",), from_source=True)
            self.assertEqual(missing.missing, ("pspell",))
            apt.assert_not_called()
            self.assertTrue(packages.resolve_modules(plan, ("pspell",)).missing)
            apt.assert_called_once()
            self.assertFalse(packages.resolve_modules(plan, ("apcu",)).packages)

    def test_immutable_bundle_even_after_preview(self) -> None:
        plan = platform_plan()
        choice = packages.resolve_modules(plan, ("xdebug",))
        with tempfile.TemporaryDirectory() as tmp, patch.object(packages, "_protected", return_value=True):
            root = Path(tmp)
            (root / choice.source.filename).write_bytes(b"bad")
            for selection in (choice, replace(choice, source=replace(choice.source, sha256="0" * 64))):
                with self.assertRaisesRegex(ManagedInstallError, "module_changed"):
                    list(packages.verified_packages(plan, packages.ModuleBundle(selection, root)))
            with self.assertRaisesRegex(ManagedInstallError, "module_changed"):
                list(packages.verified_packages(platform_plan("20.04"), packages.ModuleBundle(choice, root)))

    def test_preserve_local_ini_and_legacy_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "etc"
            (config / runtime._FOLDER).mkdir(parents=True)
            legacy = update.ModuleState(runtime._FOLDER, ("xdebug",))
            new = update.ModuleState(runtime._FOLDER + "-" + "b" * 64, ("imagick", "xdebug"))
            first = update._block(root, legacy, None)
            old = b"memory_limit=512M\n" + first + b"; keep\n"
            self.assertEqual(runtime.selection(old, config), (legacy.directory, None))
            payload = update._compose(old, first, update._block(root, new, legacy.directory))
            self.assertEqual(runtime.selection(payload, config), (new.directory, legacy.directory))
            self.assertTrue(payload.startswith(b"memory_limit=512M\n"))
            self.assertTrue(payload.endswith(b"; keep\n"))
            self.assertNotIn(b"/sysapps-modules/xdebug.so", payload)
            for unsafe in (payload * 2, b"; SysApps selection ../x base\n"):
                with self.assertRaisesRegex(ManagedInstallError, "module_changed"):
                    runtime.selection(unsafe, config)
            with self.assertRaisesRegex(ManagedInstallError, "module_changed"):
                update._compose(first * 2, first, b"")

    def test_base_can_be_restored_and_selected_again(self) -> None:
        root = Path("/opt/test")
        target = update.ModuleState("base")
        old = update.ModuleState(runtime._FOLDER + "-" + "a" * 64, ("xdebug",))
        block = update._block(root, target, old.directory)
        self.assertNotIn(b"extension=", block)
        self.assertEqual(runtime.selection(block, root), ("base", old.directory))
        self.assertEqual(update._compose(block, block, update._block(root, old, target.directory)).count(
            b"zend_extension="), 1)


class SwitchModuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ini = Path(self.temp.name) / "php.ini"
        self.raw = b"; local admin setting\nmemory_limit=256M\n"
        self.ini.write_bytes(self.raw)
        previous = update.ModuleState("base")
        target = update.ModuleState("sysapps-modules-" + "c"*64, ("xdebug",))
        self.change = update.ModuleChange(
            platform_plan(), None, previous, target, snapshot_managed_path(self.ini), self.raw + b"; switch\n",
            "conf", "unit", hashlib.sha256(self.raw).hexdigest(), 100, True, (), (),
        )
        self.live = SimpleNamespace(origin=self.change.plan, service=Mock(), enabled=True, sockets=())
        self.live.service.restart.return_value = True

    def switch(self) -> None:
        original = self.change
        def snapshot(path: Path) -> ManagedPathSnapshot:
            return snapshot_managed_path(self.ini) if path == self.ini else original.ini
        with (patch.object(update, "check_running", return_value=100),
              patch.object(update, "check_candidate"),
              patch.object(update, "snapshot_managed_path", side_effect=snapshot),
              patch.object(update, "_digest", return_value="unit"),
              patch.object(update, "fingerprint", return_value="conf"),
              patch.object(update, "current_modules", return_value=(original.target, True))):
            update._switch(original, self.live, None)

    def test_post_switch_failure_restores_exact_ini_and_restarts_previous_fpm(self) -> None:
        self.live.service.restart.side_effect = [False, True]
        with self.assertRaisesRegex(ManagedInstallError, "restored"):
            self.switch()
        self.assertEqual(self.live.service.restart.call_count, 2)
        self.assertEqual(snapshot_managed_path(self.ini), self.change.ini)

    def test_broken_recovery_is_visible(self) -> None:
        self.live.service.restart.return_value = False
        with self.assertRaisesRegex(ManagedInstallError, "rollback_incomplete"):
            self.switch()
        self.assertEqual(self.ini.read_bytes(), self.raw)

    def test_changed_ini_aborts_before_activation(self) -> None:
        self.ini.write_bytes(b"; changed while reviewing\n")
        with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
            self.switch()
        self.live.service.restart.assert_not_called()
        self.assertEqual(self.ini.read_bytes(), b"; changed while reviewing\n")

    def test_plan_must_still_match_under_lock(self) -> None:
        with (patch.object(update, "target_managed", return_value=self.change.plan),
              patch.object(update, "managed_slot_lock", return_value=nullcontext()),
              patch.object(update, "_review", return_value=nullcontext((replace(self.change, pid=44), self.live, None))),
              patch.object(update, "_switch") as switch):
            with self.assertRaisesRegex(ManagedInstallError, "plan_changed"):
                update.apply_modules(self.change)
            switch.assert_not_called()

    def test_confirmation_is_required_even_for_offline_rollback(self) -> None:
        from libs.app.menus.app_45_php_manager import modules_menu as view

        changed = Mock()
        item = view.PrivateModulesMenu(changed)
        item.plan, item.state, item.previous = self.change.plan, self.change.target, True
        item.onShowMenu()
        self.assertEqual([row.choice for row in item.menu], ["t", "u", "r"])
        with (patch.object(view, "current_modules", return_value=(item.state, True)),
              patch.object(view, "review_modules", return_value=self.change),
              patch.object(view, "print_processing_status"), patch.object(view, "printBlock"),
              patch.object(view, "cls"), patch.object(view, "confirm", return_value=False) as confirm,
              patch.object(view, "download_modules") as fetch, patch.object(view, "apply_modules") as apply):
            item._change(item.menu[-1])
            confirm.assert_called_once()
            apply.assert_not_called()
            changed.assert_not_called()
            fetch.assert_not_called()
