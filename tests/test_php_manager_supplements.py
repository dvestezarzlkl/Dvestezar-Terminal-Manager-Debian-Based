"""Template resolution for a standalone managed PHP, without a live package manager."""

from dataclasses import replace
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.php_manager import apt_review, managed_modules as runtime, module_packages as packages, module_probe
from libs.app.php_manager.extension_templates import ExtensionTemplate
from libs.app.php_manager.managed_install import (
    ManagedInstallError, _check_runtime_libraries, _required_modules, compatible_managed,
)
from libs.app.php_manager.planning import _php_extension_dependency


def package_index(names: tuple[str, ...]) -> dict[str, dict[str, str]]:
    return {name: {
        "Package": name, "Version": "1.2", "SHA256": "a" * 64, "Size": "123",
        "Depends": "php8.4-igbinary, phpapi-20240924" if name.endswith("-redis") else "libc6",
    } for name in names}


class TestSupplements(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = compatible_managed(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"), "8.4")

    def selection(self, *names: str) -> packages.ModulePlan:
        with patch.object(packages, "_index", side_effect=package_index):
            return packages.resolve_modules(self.plan, tuple(sorted(names)), from_source=False)

    def test_exact_template_and_aliases(self) -> None:
        extra = "bcmath bz2 gd igbinary imagick imap ldap memcache pgsql readline redis soap tidy xdebug xmlrpc xsl"
        selection = self.selection(*self.plan.profile.extensions, *extra.split())
        self.assertEqual(len(selection.requested), 25)
        self.assertEqual(len(selection.packages), 16)
        self.assertEqual(set(selection.modules), set(extra.split()) | {"pdo_pgsql"})
        self.assertEqual(selection.packages[-1].pin, "php8.4-xml=1.2")
        self.assertFalse(selection.missing)
        self.assertEqual(self.selection("redis").modules, ("igbinary", "redis"))
        self.assertIn(b'zend_extension="/opt/test/etc/sysapps-modules/xdebug.so"',
                      runtime._settings(Path("/opt/test"), selection.modules))
        with patch.object(packages, "_index") as apt:
            self.assertFalse(packages.resolve_modules(self.plan, ("apcu",)).packages)
            apt.assert_not_called()

    def test_missing_dependency_and_untrusted_module_name(self) -> None:
        with patch.object(packages, "_index", return_value=package_index(("php8.4-redis",))):
            selection = packages.resolve_modules(self.plan, ("redis",), from_source=False)
        self.assertEqual(selection.missing, ("igbinary",))
        with self.assertRaisesRegex(ManagedInstallError, "module_index"), packages.download_modules(selection):
            self.fail("partial download")
        with self.assertRaisesRegex(ManagedInstallError, "module_changed"):
            packages.resolve_modules(self.plan, ("../foo",))

    def test_candidate_changed_before_apply_or_cache_tampered(self) -> None:
        selection = self.selection("xdebug")
        with tempfile.TemporaryDirectory() as work, patch.object(packages, "_protected", return_value=True):
            bundle = packages.ModuleBundle(selection, Path(work))
            with patch.object(packages, "_index", return_value={}), self.assertRaisesRegex(
                    ManagedInstallError, "module_changed"):
                list(packages.verified_packages(self.plan, bundle))
            (Path(work) / "php8.4-xdebug.deb").write_bytes(b"x" * 123)
            with patch.object(packages, "_index", side_effect=package_index), self.assertRaisesRegex(
                    ManagedInstallError, "module_changed"):
                list(packages.verified_packages(self.plan, bundle))

    def test_ignore_untrusted_paths_links_and_wrong_api(self) -> None:
        row = self.selection("imagick").packages[0]
        for name, link in (("./usr/lib/php/20220829/imagick.so", False),
                           ("./usr/lib/php/20240924/imagick.so", True), ("../imagick.so", False)):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as archive:
                item = tarfile.TarInfo(name)
                item.size = 0 if link else 3
                if link:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "/tmp/wrong"
                archive.addfile(item, None if link else io.BytesIO(b"abc"))
            with patch.object(runtime.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=buf.getvalue())), self.assertRaisesRegex(ManagedInstallError, "runtime_abi"):
                runtime._unpack(Path("test.deb"), row, "20240924", Path("test"))

    def test_missing_magickwand_is_not_a_valid_module(self) -> None:
        with patch.object(Path, "is_file", return_value=True), patch.object(runtime.subprocess, "run",
                return_value=SimpleNamespace(returncode=0, stdout=b"  libMagickWand.so.6 => not found\n")), \
                self.assertRaisesRegex(ManagedInstallError, "runtime_libraries") as error:
            _check_runtime_libraries(Path("/fake"), None, modules=("imagick",))
        self.assertIn("libMagickWand", error.exception.detail)
        spec = {"module": "imagick", "requires": [{"name": "ImageMagick", "kind": "library", "abi": "match_runtime"}]}
        for modules in ([], ["imagick"]):
            result, _ = _php_extension_dependency("imagick", spec, True, {
                "modules": modules, "libraries": {"ImageMagick": {"state": "missing"}},
            })
            self.assertEqual(result["status"], "needs_abi_verification" if modules else "missing")
            self.assertEqual(result["requirements"][0]["status"], "needs_abi_verification")

    def test_xdebug_must_be_loaded_as_zend_extension(self) -> None:
        for zend in ("", "Xdebug"):
            with patch.object(module_probe, "_php", return_value=f"[PHP Modules]\nCore\nxdebug\n[Zend Modules]\n{zend}\n"):
                if zend:
                    self.assertIn("xdebug", module_probe._modules(Path("php"), ()))
                else:
                    with self.assertRaises(ManagedInstallError):
                        module_probe._modules(Path("php"), ())

    def test_missing_on_fpm_rejects_candidate_and_apt_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "sysapps-modules"
            folder.mkdir()
            (folder / "manifest.json").write_text(json.dumps({
                "requested": ["xdebug"], "api": "20240924", "files": {"xdebug": "a"},
            }))
            base = tuple(name.lower() for name in _required_modules(self.plan))
            with patch.object(runtime, "_protected", return_value=True), \
                    patch.object(runtime, "_api", return_value="20240924"), \
                    patch.object(runtime, "_digest", return_value="a"), \
                    patch.object(runtime, "_check_runtime_libraries"), \
                    patch.object(runtime, "_modules", side_effect=[(*base, "xdebug"), base]), \
                    self.assertRaisesRegex(ManagedInstallError, "module_load") as error:
                runtime.verify_modules(self.plan, root, root, root / "php.ini")
            self.assertIn("php-fpm", error.exception.detail)
        txn = apt_review.AptTransaction("8.4", (), (), (("php8.4-xdebug", "1"),), ())
        installed = {"php8.4-cli": "1", "php8.4-fpm": "1"}
        with patch("libs.app.php_manager.discovery._installed_dpkg_package",
                   side_effect=[SimpleNamespace(package=name) for name in installed]), \
                patch("libs.app.php_manager.managed_inventory._protected", return_value=True), \
                patch.object(module_probe, "_modules", side_effect=[("xdebug",), ()]), \
                self.assertRaisesRegex(apt_review.AptModuleError, "FPM.*xdebug"):
            apt_review.verify_added_modules(txn, installed, Path("/backup"))

    @unittest.skipIf(os.name == "nt", "POSIX menu")
    def test_template_supplements_reach_preview_and_only_then_apply(self) -> None:
        from contextlib import nullcontext
        from libs.app.menus.app_45_php_manager import menu as pm, template_menu

        selection = self.selection("apcu", "imagick", "xdebug")
        template = ExtensionTemplate("demo", selection.requested)
        supplement = packages.ModuleBundle(selection, Path("/opt/cache"))
        archive = Path("/opt/php.tar.gz")
        for accepted in (False, True):
            picks = [SimpleNamespace(item=SimpleNamespace(data=data)) for data in (self.plan, template)]
            instance = pm.menu()
            instance._usage = ()
            with patch.object(pm, "plan_managed_php", return_value=self.plan), \
                    patch.object(pm, "select", side_effect=picks), \
                    patch.object(pm, "load_catalog", return_value=SimpleNamespace(templates=(template,))), \
                    patch.object(pm, "resolve_modules", return_value=selection), \
                    patch.object(template_menu, "confirm", return_value=True) as approve, \
                    patch.object(pm, "_managed_archive", return_value=nullcontext(pm._Package(archive, True))), \
                    patch.object(pm, "download_modules", return_value=nullcontext(supplement)), \
                    patch.object(pm, "review_managed_artifact") as verify, \
                    patch.object(pm, "confirm", return_value=accepted), patch.object(pm, "cls"), \
                    patch.object(pm, "printBlock"), patch.object(instance, "_refresh_inventory"), \
                    patch.object(pm, "install_managed_php", return_value=self.plan.build) as install:
                self.assertFalse(instance._add_managed_php(None).hasError)
                verified = replace(self.plan, supplements=supplement)
                verify.assert_called_once_with(verified, archive)
                for name in ("imagick", "xdebug", "apcu", "APT"):
                    self.assertIn(name, approve.call_args.args[0])
                if accepted:
                    install.assert_called_once_with(verified, archive)
                else:
                    install.assert_not_called()
