"""Import and registration checks for the visible PHP Manager menu."""

import os
import ast
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


class PHPManagerMenuTests(unittest.TestCase):
    def test_idle_exit_respects_the_actual_extension_draft(self):
        from libs.app.menus.app_45_php_manager.menu import _PackagesMenu

        view = _PackagesMenu(lambda: None)
        self.assertFalse(view.idleExitSafe)
        view.snapshot = SimpleNamespace(
            modules=("php8.2-cli", "php8.2-apcu"),
            installed={"php8.2-cli": "8.2.37", "php8.2-apcu": "5.1.28"},
        )
        view.selected = {"php8.2-cli", "php8.2-apcu"}
        self.assertTrue(view.idleExitSafe)
        view.selected.add("php8.2-xdebug")
        self.assertFalse(view.idleExitSafe)
        view.selected.discard("php8.2-xdebug")
        self.assertTrue(view.idleExitSafe)

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_menu_contract_is_discoverable_on_standalone_host(self):
        menu_path = Path(__file__).parents[1] / "libs" / "app" / "menus" / "app_45_php_manager" / "menu.py"
        tree = ast.parse(menu_path.read_text(encoding="utf-8"))
        module_names = set()
        for node in tree.body:
            target = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
            elif isinstance(node, ast.AnnAssign):
                target = node.target
            if isinstance(target, ast.Name):
                module_names.add(target.id)
        self.assertIn("_MENU_NAME_", module_names)
        from libs.JBLibs.term import text_remove_terminal_ASCII_ESC
        from libs.app.menus.app_45_php_manager import menu as php_menu

        self.assertEqual(php_menu._MENU_NAME_, "PHP Manager")
        self.assertEqual(php_menu.menu._VERSION_, "0.19.0")
        with patch.object(php_menu, "discover_php", return_value={
            "installations": [{"version": "8.2.31", "sapi": "cli", "binary": "/usr/bin/php8.2"}],
            "services": [{"php_version": "8.2", "unit": "php8.2-fpm.service", "state": "active"}],
            "pools": [],
            "ispconfig": {"state": "confirmed-absent"},
        }) as discover, patch.object(php_menu, "print_processing_status") as status, \
                patch.object(php_menu, "read_apt_series_batch", return_value={}) as apt:
            instance = php_menu.menu()
            instance.onEnterMenu()
            instance.onShowMenu()
            discover.assert_called_once()
            instance.onShowMenu()
            instance._ensure_inventory()
            discover.assert_called_once()
            status.assert_called_once()
            apt.assert_called_once_with(("8.2",))
            instance.refresh_inventory(None)
            self.assertEqual(discover.call_count, 2)
        self.assertEqual(instance.inventory["ispconfig"]["state"], "confirmed-absent")
        series, *actions = [item for item in instance.menu if item is not None and item.choice]
        self.assertEqual([cell.strip() for cell in text_remove_terminal_ASCII_ESC(series.label).split("|")], [
            "PHP 8.2", "0/0", "0", "0/0", "8.2.31", php_menu.TXT_PHP_NOT_VERIFIED, "—",
        ])
        series.onSelect._runSelItem = series
        series.onSelect.onEnterMenu()
        sections = {item.choice: item for item in series.onSelect.menu if item.choice}
        self.assertEqual(set(sections), {"c", "f", "b", "u"})
        absent = next(item for item in series.onSelect.menu if item.label.strip() == "ISPConfig")
        self.assertEqual(absent.atRight, php_menu.TXT_PHP_ISPCONFIG_ABSENT)
        cli = sections["c"]
        cli.onSelect._runSelItem = cli
        cli.onSelect.onEnterMenu()
        self.assertEqual(cli.onSelect.menu[0].label.strip(), "/usr/bin/php8.2")
        fpm = sections["f"]
        fpm.onSelect._runSelItem = fpm
        fpm.onSelect.onEnterMenu()
        service_item = next(item for item in fpm.onSelect.menu if item.choice == "mng")
        self.assertEqual(service_item.data[1], "php8.2-fpm.service")
        update = sections["u"]
        update.onSelect._runSelItem = update
        update.onSelect.onEnterMenu()
        update.onSelect.onShowMenu()
        self.assertEqual([item.choice for item in update.onSelect.menu], ["c", "u", "m"])
        with patch.object(php_menu, "transition_present", return_value=True):
            update.onSelect.onShowMenu()
            self.assertEqual([item.choice for item in update.onSelect.menu if item.choice], ["c", "r", "k"])
            series.onSelect._compose(update.data)
            self.assertNotIn("b", [row.choice for row in series.onSelect.menu])
        self.assertEqual([(item.choice, item.label.strip()) for item in actions], [
            ("u", php_menu.TXT_PHP_CHECK_UPDATE),
            ("t", php_menu.TXT_PHP_TEMPLATES),
            ("a", php_menu.TXT_PHP_INSTALL_PARALLEL),
            ("b", php_menu.TXT_PHP_BUILD_DRAFT),
            ("p", php_menu.TXT_PHP_API_SETTINGS),
            ("d", php_menu.TXT_PHP_DIAGNOSTICS),
        ])
        diagnostics = actions[-1]
        diagnostics.onSelect._runSelItem = diagnostics
        diagnostics.onSelect.onEnterMenu()
        diagnostics.onSelect.onShowMenu()
        self.assertEqual([item.choice for item in diagnostics.onSelect.menu], ["j", "p", "r"])
        result = instance.show_inventory(None)
        path = Path(result.ok.rsplit(" ", 1)[-1])
        try:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["ispconfig"]["state"], "confirmed-absent")
        finally:
            path.unlink()

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_first_managed_php_action_confirms_before_install_and_refreshes(self):
        from libs.app.menus.app_45_php_manager import menu as pm
        from libs.app.php_manager.managed_install import ManagedInstallError, compatible_php82

        instance = pm.menu()
        instance.onEnterMenu()
        instance._refresh_requested = False
        plan = compatible_php82(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"))
        path = Path("/var/tmp/php-8.2.37-cli-fpm.tar.gz")
        plan_choice = SimpleNamespace(item=SimpleNamespace(data=plan))
        file_choice = SimpleNamespace(item=SimpleNamespace(data="file"))
        choices = [None, plan_choice, file_choice, plan_choice, file_choice, plan_choice, file_choice]
        def installation_plan(series: str):
            if series != plan.build.series:
                raise ManagedInstallError("occupied")
            return plan

        with patch.object(pm, "plan_managed_php", side_effect=installation_plan), \
                patch.object(pm, "select", side_effect=choices), \
                patch.object(pm, "load_catalog", return_value=SimpleNamespace(templates=())), \
                patch.object(pm, "get_input", side_effect=["", str(path), ""]), \
                patch.object(pm, "selectFile", side_effect=[None, Path("/var/tmp/build.zip")]) as picker, \
                patch.object(pm, "review_managed_artifact") as verify, \
                patch.object(pm, "confirm", side_effect=[False, True]) as confirm, \
                patch.object(pm, "install_managed_php", return_value=plan.build) as install, \
                patch.object(instance, "_refresh_inventory"), \
                patch.object(pm, "cls"), patch("builtins.print"):
            self.assertFalse(instance._add_managed_php(None).hasError)
            picker.assert_not_called()
            self.assertFalse(instance._add_managed_php(None).hasError)
            verify.assert_not_called()
            confirm.assert_not_called()
            self.assertFalse(instance._add_managed_php(None).hasError)
            verify.assert_called_once_with(plan, path)
            install.assert_not_called()
            self.assertFalse(instance._refresh_requested)
            self.assertIn(plan.build.version, instance._add_managed_php(None).ok)
            self.assertEqual(confirm.call_count, 2)
            self.assertEqual(picker.call_count, 2)
            verify.assert_called_with(plan, Path("/var/tmp/build.zip"))
            install.assert_called_once_with(plan, Path("/var/tmp/build.zip"))
            self.assertTrue(instance._refresh_requested)

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_build_module_selection_displays_actual_profile_before_download(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as pm

        plan = pm.compatible_managed(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"), "8.2")
        choices = [SimpleNamespace(item=SimpleNamespace(data=plan)), None]
        catalog = SimpleNamespace(templates=(SimpleNamespace(name="demo"),))
        with patch.object(pm, "plan_managed_php", return_value=plan), \
                patch.object(pm, "select", side_effect=choices) as select, \
                patch.object(pm, "load_catalog", return_value=catalog), \
                patch.object(pm, "_managed_archive") as download:
            pm.menu()._add_managed_php(None)
            options = select.call_args.args[1]
            self.assertEqual([(i.choice, i.label) for i in options],
                             [("d", pm.text_color(pm.TXT_PHP_RELEASE_DEFAULT_PROFILE, pm.en_color.BRIGHT_GREEN)),
                              ("1", "demo")])
            title = select.call_args.kwargs["title"]
            self.assertIn(plan.build.version, str(title))
            self.assertIn(", ".join(plan.profile.extensions), str(title))
            download.assert_not_called()

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_package_source_keeps_template_and_reports_actual_fallback(self) -> None:
        from contextlib import nullcontext
        from libs.app.menus.app_45_php_manager import menu as pm, template_menu

        plan = pm.compatible_managed(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"), "8.2")
        template = pm.ExtensionTemplate("demo", ("apcu",))
        stored = Path("/var/tmp/operator.zip")
        picks = [SimpleNamespace(item=SimpleNamespace(data=data)) for data in (plan, template, "download")]
        with patch.object(pm, "plan_managed_php", return_value=plan), \
                patch.object(pm, "select", side_effect=picks) as select, \
                patch.object(pm, "load_catalog", return_value=SimpleNamespace(templates=(template,))), \
                patch.object(template_menu, "confirm", return_value=True) as matches, \
                patch.object(pm, "download_managed_release", side_effect=pm.ManagedInstallError("artifact_download")), \
                patch.object(pm, "_choose_archive", return_value=stored), \
                patch.object(pm, "review_managed_artifact") as verify, \
                patch.object(pm, "confirm", side_effect=[True, False]), \
                patch.object(pm, "cls"), patch.object(pm, "printBlock") as block, \
                patch.object(pm, "install_managed_php") as install:
            self.assertFalse(pm.menu()._add_managed_php(None).hasError)
            self.assertIn(pm.TXT_PHP_PROFILE_MATCH, matches.call_args.args[0])
            self.assertNotIn(pm.TXT_PHP_TEMPLATE_ACCEPT, matches.call_args.args[0])
            title = str(select.call_args.kwargs["title"])
            for part in (plan.build.version, plan.artifact.target, plan.release_tag, "demo", "apcu"):
                self.assertIn(part, title)
            d, f = select.call_args.args[1]
            self.assertEqual(d.label, pm.text_color(pm.TXT_PHP_RELEASE_DOWNLOAD.format(version=plan.build.version),
                                                     pm.en_color.BRIGHT_GREEN))
            self.assertEqual((d.choice, f.choice), ("d", "f"))
            verify.assert_called_once_with(plan, stored)
            final = str(block.call_args.args[0])
            for part in (plan.build.version, "demo", pm.TXT_PHP_SOURCE_DISK, str(stored), plan.build.unit):
                self.assertIn(part, final)
            self.assertNotIn(pm.TXT_PHP_SOURCE_REMOTE, final)
            install.assert_not_called()
        with patch.object(pm, "select", return_value=picks[-1]), \
                patch.object(pm, "download_managed_release", return_value=nullcontext(stored)) as download:
            with pm._managed_archive(plan) as package:
                self.assertEqual(package.source, pm.TXT_PHP_SOURCE_REMOTE)
                download.assert_called_once_with(plan)

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_missing_repository_package_blocks_partial_managed_install(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as pm, template_menu

        plan = pm.compatible_managed(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"), "8.2")
        template = pm.ExtensionTemplate("required", ("apcu", "xdebug"))
        picks = [SimpleNamespace(item=SimpleNamespace(data=data)) for data in (plan, template)]
        with patch.object(pm, "plan_managed_php", return_value=plan), \
                patch.object(pm, "select", side_effect=picks), \
                patch.object(pm, "load_catalog", return_value=SimpleNamespace(templates=(template,))), \
                patch.object(pm, "resolve_modules", return_value=pm.ModulePlan(template.extensions, (), ("xdebug",))), \
                patch.object(template_menu, "anyKey"), patch.object(template_menu, "confirm") as confirm, \
                patch("builtins.print") as show, patch.object(pm, "_managed_archive") as download:
            self.assertTrue(pm.menu()._add_managed_php(None).hasError)
            self.assertIn("xdebug", str(show.call_args))
            self.assertIn("apcu", str(show.call_args))
            confirm.assert_not_called()
            download.assert_not_called()

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_managed_patch_labels_and_saved_rollback_are_independent(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as pm
        from libs.app.php_manager.installation_usage import InstallationUsage, InstallationView
        from libs.app.php_manager.ispconfig_registration import RegistrationMatch
        from libs.app.php_manager.managed_inventory import managed_php
        from libs.app.php_manager.source_builds import source_build_profiles

        platform = dict(os_id="ubuntu", version_id="24.04", arch="x86_64")
        plan = pm.compatible_managed(platform, "8.2")
        old = pm.BuildIdentity(managed_php("8.2.36"), "f" * 64)
        new = pm.BuildIdentity(plan.build, plan.artifact.cli_sha256)
        self.assertNotIn(old.build.version, [p.version for p in source_build_profiles()])
        self.assertIn(old.build.version, [p.version for p in source_build_profiles(include_previous=True)])

        def usage(ref: pm.BuildIdentity) -> InstallationUsage:
            view = InstallationView("8.2", (ref.build.version,), [], [], [], managed=True)
            return InstallationUsage(view, "confirmed-absent", RegistrationMatch("not_registered"), 0)

        with patch.object(pm, "target_managed", return_value=plan), \
                patch.object(pm, "detect_platform", return_value=platform), \
                patch.object(pm, "build_labels", return_value=(old, None)) as labels:
            updates = pm._UpdatesMenu(lambda: None)
            updates.usage = usage(old)
            review = pm._cached_update(updates.usage)
            self.assertEqual((review.status, review.version), (pm.TXT_PHP_TABLE_UPDATE, "8.2.37"))
            updates.onShowMenu()
            actions = {i.choice: i for i in updates.menu if i.choice}
            self.assertEqual(set(actions), {"c", "u"})
            self.assertEqual(actions["u"].atRight, new.label)
            labels.return_value = (new, old)
            updates.usage = usage(new)
            updates.onShowMenu()
            actions = {i.choice: i for i in updates.menu if i.choice}
            self.assertEqual(set(actions), {"c", "r"})
            self.assertEqual(actions["r"].atRight, old.label)
            self.assertEqual(pm._cached_update(updates.usage).status, pm.TXT_PHP_TABLE_CURRENT)
            labels.return_value = (None, None)
            self.assertEqual(pm._cached_update(updates.usage).status, pm.TXT_PHP_NOT_VERIFIED)

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_root_table_separates_apt_and_managed_and_shows_repository_candidate(self):
        from libs.JBLibs.term import en_color, text_color, text_remove_terminal_ASCII_ESC
        from libs.app.menus.app_45_php_manager import menu as pm
        from libs.app.php_manager.apt_review import AptSeries
        from libs.app.php_manager.installation_usage import InstallationUsage, InstallationView
        from libs.app.php_manager.ispconfig_registration import Registration, RegistrationMatch

        apt_view = InstallationView("8.2", ("8.2.30",), [], [], [])
        managed_view = InstallationView("8.2", ("8.2.37",), [], [], [], managed=True)
        managed_registration = RegistrationMatch(
            "registered", Registration(13, True, {}, web_count=7, fpm_web_count=1),
            checked_fields=frozenset({"php_fpm_init_script"}),
        )
        usages = (
            InstallationUsage(apt_view, "confirmed-present", RegistrationMatch("unverified"), None,
                              {"fpm": 2, "cli": 0}),
            InstallationUsage(managed_view, "confirmed-present", managed_registration, None,
                              {"fpm": 1, "cli": 1, "cgi": 0}),
        )
        snapshot = AptSeries("8.2", {"php8.2-fpm": "8.2.30-1"}, {"php8.2-fpm": "1:8.2.36-1"},
                             frozenset({"php8.2-fpm"}))
        plan = pm.compatible_managed(dict(os_id="ubuntu", version_id="24.04", arch="x86_64"), "8.2")
        current = pm.BuildIdentity(plan.build, plan.artifact.cli_sha256)
        with patch.object(pm, "discover_php", return_value={}), \
                patch.object(pm, "read_installation_usage", return_value=usages), \
                patch.object(pm, "build_labels", return_value=(current, None)), \
                patch.object(pm, "read_apt_series_batch", return_value={"8.2": snapshot}), \
                patch.object(pm, "detect_platform", return_value={
                    "os_id": "ubuntu", "version_id": "24.04", "arch": "x86_64",
                }), patch.object(pm, "print_processing_status"):
            instance = pm.menu()
            instance.onEnterMenu()
            instance.onShowMenu()

        header, apt, managed = instance.menu[:3]
        self.assertEqual([cell.strip() for cell in header.label.split("|")[1:4]], ["FPM (R/W)", "CLI (R)", "CGI (R/W)"])
        self.assertEqual((apt.choice, managed.choice), ("8.2", "m8.2"))
        self.assertEqual([cell.strip() for cell in text_remove_terminal_ASCII_ESC(apt.label).split("|")[1:]], [
            "2/?", "0", "?/?", "8.2.30", pm.TXT_PHP_TABLE_UPDATE, "8.2.36",
        ])
        self.assertEqual([cell.strip() for cell in text_remove_terminal_ASCII_ESC(managed.label).split("|")[1:]], [
            "1/1", "1", "0/0", "8.2.37", pm.TXT_PHP_TABLE_CURRENT, "—",
        ])
        self.assertIn(text_color(pm.TXT_PHP_TABLE_UPDATE, en_color.BRIGHT_YELLOW), apt.label)
        self.assertIn(text_color(pm.TXT_PHP_TABLE_CURRENT, en_color.BRIGHT_GREEN), managed.label)
        self.assertIn(text_color("0", en_color.BRIGHT_BLACK), managed.label)

    @unittest.skipIf(os.name == "nt", "APT comparisons and c_menu require POSIX")
    def test_apt_package_updates_keep_php_target_empty_when_version_does_not_change(self):
        from libs.app.menus.app_45_php_manager import menu as pm
        from libs.app.php_manager.apt_review import AptSeries
        from libs.app.php_manager.installation_usage import InstallationUsage, InstallationView
        from libs.app.php_manager.ispconfig_registration import RegistrationMatch

        view = InstallationView("7.4", ("7.4.33",), [], [], [])
        usage = InstallationUsage(view, "confirmed-present", RegistrationMatch("unverified"), None)
        for package, installed, candidate in (
            ("php7.4-cli", "1:7.4.33-26+ubuntu24.04.1", "1:7.4.33-37+ubuntu24.04.1"),
            ("php7.4-xdebug", "3.1.0", "3.1.1"),
        ):
            with self.subTest(package=package):
                snapshot = AptSeries("7.4", {package: installed}, {package: candidate}, frozenset({package}))
                review = pm._cached_update(usage, snapshot)
                self.assertEqual(review.status, pm.TXT_PHP_TABLE_PACKAGE_UPDATE)
                self.assertIsNone(review.version)
                self.assertEqual(review.details, (f"{package}  {installed} → {candidate}",))

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_sapi_usage_distinguishes_same_series_and_requires_matching_fields(self):
        from libs.JBLibs.c_menu import c_menu_item
        from libs.app.menus.app_45_php_manager import menu as pm
        from libs.app.php_manager.installation_usage import InstallationUsage, InstallationView
        from libs.app.php_manager.ispconfig_registration import Registration, RegistrationMatch

        def open_series(version, managed, record, webs, apache, fields):
            view = InstallationView(
                "8.2", (version,),
                [{"sapi": "cli", "binary": "/usr/bin/php8.2", "version": version},
                 {"sapi": "fpm", "binary": "/usr/sbin/php-fpm8.2", "version": version}],
                [], [], managed=managed,
            )
            registration = Registration(record, True, {}, server_id=1, web_count=webs + 2, fpm_web_count=webs)
            usage = InstallationUsage(view, "confirmed-present",
                                      RegistrationMatch("registered", registration, checked_fields=frozenset(fields)), apache)
            series = pm._SeriesMenu(lambda: None)
            series._runSelItem = c_menu_item("PHP", data=usage)
            series.onEnterMenu()
            fpm = next(item for item in series.menu if item.choice == "f")
            cli = next(item for item in series.menu if item.choice == "c")
            return fpm, cli

        known = ("php_cli_binary", "php_fpm_init_script")
        apt, apt_cli = open_series("8.2.30", False, 9, 0, None, known)
        managed, managed_cli = open_series("8.2.37", True, 13, 1, 0, known)
        partial, _ = open_series("8.2.37", True, 13, 1, 2, ("php_cli_binary",))
        self.assertIn("ISPConfig: #9", apt.atRight)
        self.assertIn(f"{pm.TXT_PHP_SAPI_ISPCONFIG_WEBS}: 0", apt.atRight)
        self.assertIn(f"{pm.TXT_PHP_SAPI_APACHE_VHOSTS}: {pm.TXT_PHP_NOT_VERIFIED}", apt.atRight)
        self.assertIn("ISPConfig: #13", managed.atRight)
        self.assertIn(f"{pm.TXT_PHP_SAPI_ISPCONFIG_WEBS}: 1", managed.atRight)
        self.assertIn(f"{pm.TXT_PHP_SAPI_APACHE_VHOSTS}: 0", managed.atRight)
        self.assertIn(f"{pm.TXT_PHP_SAPI_ISPCONFIG_WEBS}: {pm.TXT_PHP_NOT_VERIFIED}", partial.atRight)
        self.assertIn(f"{pm.TXT_PHP_SAPI_APACHE_VHOSTS}: 2", partial.atRight)
        for cli, record in ((apt_cli, 9), (managed_cli, 13)):
            self.assertIn(f"ISPConfig: #{record}", cli.atRight)
            self.assertIn(f"{pm.TXT_PHP_SAPI_CLI_JOBS}: {pm.TXT_PHP_NOT_VERIFIED}", cli.atRight)

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_selected_cgi_and_fpm_details_show_only_their_assigned_sites(self):
        from libs.JBLibs.c_menu import c_menu_item
        from libs.app.menus.app_45_php_manager import menu as pm
        from libs.app.php_manager.installation_usage import InstallationUsage, InstallationView
        from libs.app.php_manager.ispconfig_registration import AssignedWebsite, Registration, RegistrationMatch

        reg = Registration(9, True, {}, server_id=1, web_count=7, fpm_web_count=1, cgi_web_count=2)
        fields = frozenset({"php_fpm_init_script", "php_fastcgi_binary"})
        view = InstallationView("8.2", ("8.2.30",), [], [], [])
        usage = InstallationUsage(view, "confirmed-present", RegistrationMatch("registered", reg, checked_fields=fields), None)
        cgi = pm._CgiMenu()
        fpm = pm._FpmMenu()
        with patch("libs.app.php_manager.installation_usage.read_assigned_websites", side_effect=[
            (AssignedWebsite("cgi.example.test", False), AssignedWebsite("cgi2.example.test", True)),
            (AssignedWebsite("fpm.example.test", True),),
        ]) as read:
            for detail in (cgi, fpm):
                detail._runSelItem = c_menu_item("PHP", data=usage)
                detail.onEnterMenu()
        self.assertEqual([call.args for call in read.call_args_list], [(reg, "cgi"), (reg, "fpm")])
        self.assertIn((pm.TXT_PHP_SAPI_CGI_USAGE, "2"), pm._sapi_usage_rows("cgi", usage))
        self.assertEqual(next(row.atRight for row in cgi.menu if row.label.strip() == "cgi.example.test"), pm.TXT_PHP_DISABLED)
        self.assertEqual(next(row.atRight for row in fpm.menu if row.label.strip() == "fpm.example.test"), pm.TXT_PHP_SITE_ACTIVE)
        self.assertNotIn("cgi.example.test", [row.label.strip() for row in fpm.menu])

    @unittest.skipIf(os.name == "nt", "systemd runtime is POSIX-only")
    def test_full_status_accepts_inactive_and_live_log_ctrl_c_returns(self):
        from libs.app import menu_service_controls as controls

        service = SimpleNamespace(fullName="php8.2-fpm.service")
        with patch.object(controls, "cls"), patch.object(controls, "anyKey") as pause, patch(
            "builtins.print",
        ) as output, patch.object(
            controls.subprocess, "run",
            return_value=SimpleNamespace(returncode=3, stdout="Loaded: loaded\\nActive: inactive\\n"),
        ) as run:
            report = controls.view_service_status(service, error="error")
            self.assertFalse(report.err)
            self.assertEqual(run.call_args.args[0],
                             ["systemctl", "--no-pager", "--full", "status", "--", service.fullName])
            self.assertIn("Active: inactive", output.call_args.args[0])
            pause.assert_called_once()
        with patch.object(controls, "cls"), patch("builtins.print"), patch.object(
            controls.subprocess, "run", side_effect=KeyboardInterrupt,
        ) as run:
            report = controls.view_live_service_log(service, exit_hint="Ctrl+C", error="error")
            self.assertFalse(report.err)
            self.assertIn("--follow", run.call_args.args[0])
            self.assertIn("--unit=php8.2-fpm.service", run.call_args.args[0])

    @unittest.skipIf(os.name == "nt", "PHP runtime is POSIX-only")
    def test_php_ini_selects_loaded_path_and_editor_preserves_backup(self):
        from tempfile import TemporaryDirectory
        from libs.app import menu_file_editor as editor
        from libs.app.php_manager.ini_editor import observed_ini
        from libs.app.php_manager.installation_usage import InstallationView

        with TemporaryDirectory() as directory:
            root = Path(directory)
            cli = root / "cli/php.ini"
            fpm = root / "fpm/php.ini"
            view = InstallationView("8.2", ("8.2.37",), [
                {"sapi": sapi, "status": "observed", "binary": binary,
                 "ini": {"Loaded Configuration File": str(ini)}}
                for sapi, binary, ini in (("cli", "/usr/bin/php8.2", cli), ("fpm", "/usr/sbin/php-fpm8.2", fpm))
            ], [], [])
            self.assertEqual(observed_ini(view, "cli").config, cli)
            self.assertEqual(observed_ini(view, "fpm").config, fpm)
            self.assertIsNone(observed_ini(view, "cgi"))

            with patch.object(editor.shutil, "which", side_effect=[None, None, "/usr/bin/vi"]) as which:
                self.assertEqual(editor.terminal_editor(), "/usr/bin/vi")
                self.assertEqual([call.args[0] for call in which.call_args_list], ["mcedit", "nano", "vi"])
            fpm.parent.mkdir()
            fpm.write_text("memory_limit=32M", encoding="utf-8")
            fake = root / "test-editor"
            fake.write_text('#!/bin/sh\nprintf "memory_limit=64M" > "$1"\n', encoding="utf-8")
            fake.chmod(0o700)
            backup, ok = editor.edit_with_backup(fpm, str(fake), root / "history")
            self.assertTrue(ok)
            self.assertEqual(fpm.read_text(), "memory_limit=64M")
            self.assertEqual(backup.read_text(), "memory_limit=32M")
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "systemd runtime is POSIX-only")
    def test_verify_packaged_fpm_uses_binary_name_distinct_from_package_name(self):
        from libs.app.php_manager import fpm_service
        from libs.app.php_manager.discovery import PackageEvidence
        from libs.app.php_manager.installation_usage import InstallationView

        unit = "php8.2-fpm.service"
        binary = Path("/usr/sbin/php-fpm8.2")
        unitfile = Path("/usr/lib/systemd/system") / unit
        cfg = Path("/etc/php/8.2/fpm/php-fpm.conf")
        view = InstallationView("8.2", ("8.2.30",), [], [{"unit": unit}], [])
        status = SimpleNamespace(
            Id=unit, LoadState="loaded", FragmentPath=str(unitfile),
            ExecStart=f"{{ path={binary} ; argv[]={binary} --nodaemonize --fpm-config {cfg} ; ignore_errors=no }}",
        )
        owners = {
            binary: PackageEvidence("php8.2-fpm", "8.2.30"),
            unitfile: PackageEvidence("php8.2-fpm", "8.2.30"),
        }
        with patch.object(fpm_service, "_installed_dpkg_package", side_effect=owners.get), patch.object(
            fpm_service, "c_service", return_value=SimpleNamespace(status=lambda: status),
        ):
            verified = fpm_service.verify_fpm(view, unit)
            self.assertIsNotNone(verified)
            self.assertEqual((verified.origin, verified.binary, verified.config), ("apt", binary, cfg))
            owners[binary] = PackageEvidence("foreign-fpm", "8.2.30")
            self.assertIsNone(fpm_service.verify_fpm(view, unit))

    @unittest.skipIf(os.name == "nt", "systemd runtime is POSIX-only")
    def test_exact_fpm_command_accepts_dev_unit_shapes_and_rejects_another_configuration(self):
        from libs.app.php_manager.fpm_service import _execution_config

        for binary, config, ini, args, expected_ini in (
            ("/usr/sbin/php-fpm8.2", "/etc/php/8.2/fpm/php-fpm.conf", "/etc/php/8.2/fpm/php.ini",
             "--nodaemonize --fpm-config /etc/php/8.2/fpm/php-fpm.conf", None),
            ("/opt/phpsys/php-8.2.37/sbin/php-fpm", "/opt/phpsys/php-8.2.37/etc/php-fpm.conf",
             "/opt/phpsys/php-8.2.37/etc/php.ini",
             "-c /opt/phpsys/php-8.2.37/etc/php.ini -F -y /opt/phpsys/php-8.2.37/etc/php-fpm.conf",
             Path("/opt/phpsys/php-8.2.37/etc/php.ini")),
        ):
            status = SimpleNamespace(ExecStart=f"{{ path={binary} ; argv[]={binary} {args} ; ignore_errors=no }}")
            self.assertEqual(_execution_config(status, Path(binary), Path(config), Path(ini)), (True, expected_ini))
            status.ExecStart = status.ExecStart.replace(config, "/etc/php/8.3/fpm/php-fpm.conf")
            self.assertEqual(_execution_config(status, Path(binary), Path(config), Path(ini)), (False, None))

    @unittest.skipIf(os.name == "nt", "c_menu runtime is POSIX-only")
    def test_fpm_menu_revalidates_before_mutation_and_only_offers_supported_reload(self):
        from libs.JBLibs.systemdService import ServiceAction
        from libs.app.menus.app_45_php_manager import fpm_menu

        subject = fpm_menu.FpmServiceMenu()
        subject.unit = "php8.2-fpm.service"
        subject.usage = SimpleNamespace(fpm_ispconfig_webs=1, apache_vhosts=None)
        service = SimpleNamespace(
            fullName=subject.unit,
            enabled=lambda status: True,
            running=lambda status: True,
        )
        target = SimpleNamespace(
            status=SimpleNamespace(ActiveState="active", CanReload=True),
            service=service, identity=("apt", subject.unit), origin="apt",
            validate_config=lambda: False,
        )
        with patch.object(fpm_menu.os, "geteuid", return_value=0), patch.object(subject, "_verified", return_value=target):
            subject.onShowMenu()
            self.assertIn("rl", [item.choice for item in subject.menu])
            target.status.CanReload = False
            subject.onShowMenu()
            self.assertNotIn("rl", [item.choice for item in subject.menu])
            with patch.object(fpm_menu, "cls"), patch.object(fpm_menu, "confirm", return_value=True), patch.object(
                fpm_menu, "run_service_action",
            ) as apply:
                result = subject._change(ServiceAction.RESTART)
                self.assertEqual(result.err, fpm_menu.TXT_PHP_SERVICE_CONFIG_FAILED)
                apply.assert_not_called()
        with patch.object(fpm_menu.os, "geteuid", return_value=0), patch.object(
            subject, "_verified", side_effect=[target, None],
        ), patch.object(fpm_menu, "cls"), patch.object(fpm_menu, "confirm", return_value=True), patch.object(
            fpm_menu, "run_service_action",
        ) as apply:
            result = subject._change(ServiceAction.STOP)
            self.assertEqual(result.err, fpm_menu.TXT_PHP_SERVICE_OWNERSHIP)
            apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()
