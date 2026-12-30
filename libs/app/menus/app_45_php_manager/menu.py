"""PHP inventory, ISPConfig review, and guarded package and service menus."""

from __future__ import annotations

import json
import re
import subprocess
import tarfile
import tempfile
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from textwrap import wrap
from collections.abc import Callable, Iterable
from typing import Any, Iterator, Optional

from libs.JBLibs.c_menu import (
    c_menu,
    c_menu_block_items,
    c_menu_item,
    c_menu_title_label,
    onSelReturn,
    printBlock,
)
from libs.JBLibs.managed_fs import ManagedFsError
from libs.JBLibs.input import anyKey, confirm, get_input, select, select_check, select_item, selectFile
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import cls, en_color, print_processing_status, text_color
from libs.app.menu_file_editor import edit_with_backup, terminal_editor
from libs.app.php_manager.apt_transition import (
    CLI, FPM, UNIT, Transfer, apply_transfer, review_transfer, transition_plan, transition_present,
)
from libs.app.php_manager.apt_review import (
    AptModuleError, AptSeries, AptTransaction, apply_reviewed_transaction, cached_upgrade_pins,
    read_apt_series, read_apt_series_batch, review_module_changes, review_upgrade,
)
from libs.app.php_manager.catalog import collect_observed_versions, detect_platform
from libs.app.php_manager.discovery import as_json, discover_php
from libs.app.php_manager.extension_templates import (
    ExtensionTemplate, TemplateAvailability, load_catalog,
)
from libs.app.php_manager.managed_install import (
    MANAGED_SERIES, ManagedInstallError, ManagedInstallPlan, compatible_managed, install_managed_php,
    plan_managed_php, review_managed_artifact, target_managed,
)
from libs.app.php_manager.managed_download import download_managed_release, release_asset_name
from libs.app.php_manager.managed_health import WebProbe
from libs.app.php_manager.managed_revisions import BuildIdentity
from libs.app.php_manager.managed_remove import Removal, apply_removal, review_removal
from libs.app.php_manager.managed_jailkit import JAILKIT, apply_jailkit, review_jailkit, section_name
from libs.app.php_manager.managed_update import Change, apply_change, build_labels, review_change
from libs.app.php_manager.source_builds import SourceBuildProfile, source_build_profiles
from libs.app.php_manager.profiles import load_profile, make_profile, render_profile
from libs.app.php_manager.ispconfig_export import (
    ISPConfigExportBlocked,
    export_installation,
    render_export_yaml,
)
from libs.app.php_manager.installation_usage import InstallationUsage, read_installation_usage, usage_inventory
from libs.app.php_manager.ispconfig_registration import SAPI_REGISTRATION_FIELDS, SAPI_WEBSITE_MODES
from libs.app.php_manager.ispconfig_form import RegistrationForm, registration_form
from libs.app.php_manager.ispconfig_inventory import ISPConfigInventory, read_ispconfig_inventory
from libs.app.php_manager.ispconfig_addon import extension_installed
from libs.app.php_manager.ispconfig_api import ISPConfigApiError, review_api
from libs.app.php_manager.ispconfig_sync import (
    RegistrationChange, apply_registration, current_usage, locally_owned, review_registration,
)
from libs.app.php_manager.ini_editor import observed_ini, verify_loaded_ini
from libs.app.php_manager.module_packages import ModulePlan, download_modules, resolve_modules
from libs.app.php_manager.planning import DependencyPlanError, build_dependency_plan
from libs.app.php_manager.template import (
    TemplateValidationError,
    default_template_path,
    load_template,
)
from libs.app.runtime_lock import runtime_operation
from libs.JBLibs.helper import loadLng
from libs.app.php_manager.apt_retirement import retired
from libs.app.php_manager.apt_sources import has_source_backup
from .retirement_menu import RetirementMenu, apt_failure, apt_probe
from .fpm_menu import FpmServiceMenu, fpm_state
from .ispconfig_api_menu import ISPConfigApiMenu, api_configuration_status, api_message
from .ispconfig_inventory_menu import ISPConfigInventoryMenu
from .lng.default import *
from .template_menu import TemplatesMenu, choose_template, module_source, review_template_choice
from .modules_menu import PrivateModulesMenu

loadLng()


_MENU_NAME_: str = TXT_PHP_MENU


def _section(label: str) -> c_menu_title_label:
    return c_menu_title_label(text_color(label, en_color.BRIGHT_CYAN))


def _save_report(contents: str, suffix: str) -> onSelReturn:
    try:
        # A new owner-only file avoids overwriting existing files or following symlinks.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="php-manager-",
                                         suffix=suffix, delete=False) as report:
            report.write(contents)
        return onSelReturn(ok=f"{TXT_PHP_FILE_SAVED} {report.name}")
    except OSError:
        return onSelReturn(err=TXT_PHP_FILE_ERROR)


@dataclass(frozen=True)
class _UpdateReview:
    status: str
    version: str | None
    details: tuple[str, ...]


_PHP_PACKAGE_VERSION = re.compile(r"(?:\d+:)?(\d+\.\d+\.\d+)(?:[+~\-]|$)")


def _cached_update(view: InstallationUsage, snapshot: AptSeries | None = None) -> _UpdateReview:
    installation = view.installation
    if installation.managed:
        version = installation.builds[0]
        platform = detect_platform()
        try:
            plan = compatible_managed(platform, installation.series)
        except ManagedInstallError:
            return _UpdateReview(TXT_PHP_TABLE_NO_TARGET, None, (TXT_PHP_NO_MANAGED_CANDIDATE,))
        current, _ = build_labels(plan.build)
        target = BuildIdentity(plan.build, plan.artifact.cli_sha256)
        if current is None or current.build.version != version or current.patch > target.patch:
            return _UpdateReview(TXT_PHP_NOT_VERIFIED, None, (TXT_PHP_NO_MANAGED_CANDIDATE,))
        if current == target:
            return _UpdateReview(TXT_PHP_TABLE_CURRENT, None, (TXT_PHP_NO_NEWER_PIN,))
        same_patch = current.patch == target.patch
        return _UpdateReview(
            TXT_PHP_SWITCH_AVAILABLE if same_patch else TXT_PHP_TABLE_UPDATE,
            target.identity[:12] if same_patch else target.build.version,
            (f"PHP {current.label} → {target.label}", f"GitHub Actions #{plan.artifact.artifact_id}"),
        )
    if snapshot is None:
        snapshot = read_apt_series(installation.series)
    if not snapshot.installed:
        return _UpdateReview(TXT_PHP_NOT_VERIFIED, None, (TXT_PHP_NO_APT_INSTALLED,))
    pins = cached_upgrade_pins(snapshot)
    missing = snapshot.installed.keys() - snapshot.repositories
    details = tuple(f"{name}  {snapshot.installed[name]} → {target}" for name, target in sorted(pins.items()))
    if missing:
        details += (TXT_PHP_NO_CANDIDATE + "  " + ", ".join(sorted(missing)),)
    if not details:
        details = (TXT_PHP_NO_NEWER_APT,)
    if not pins:
        return _UpdateReview(TXT_PHP_TABLE_NO_TARGET if missing else TXT_PHP_TABLE_CURRENT, None, details)
    versions: set[str] = set()
    for sapi in SAPI_REGISTRATION_FIELDS:
        package = snapshot.package(sapi)
        if package not in pins:
            continue
        current = _PHP_PACKAGE_VERSION.match(snapshot.installed[package])
        target = _PHP_PACKAGE_VERSION.match(pins[package])
        if current and target and current[1] != target[1]:
            versions.add(target[1])
    if not versions:
        return _UpdateReview(TXT_PHP_TABLE_PACKAGE_UPDATE, None, details)
    return _UpdateReview(TXT_PHP_TABLE_UPDATE, ", ".join(sorted(versions)), details)


def _apply_apt_plan(
    rebuild: Callable[[], AptTransaction], on_applied: Callable[[], None],
    *, when_empty: Callable[[], onSelReturn] | None = None,
) -> onSelReturn:
    try:
        transaction = rebuild()
        if not transaction.operations:
            return when_empty() if when_empty else onSelReturn(ok=TXT_PHP_NO_UPGRADE)
        cls()
        print("\n".join(transaction.operations), flush=True)
        if not confirm(TXT_PHP_APT_CONFIRM):
            return onSelReturn(ok=TXT_PHP_APT_CANCEL)
        with runtime_operation("PHP Manager APT transaction"):
            backup = apply_reviewed_transaction(transaction, rebuild)
        on_applied()
        return onSelReturn(ok=f"{TXT_PHP_APT_OK} {backup}", endMenu=True)
    except AptModuleError as error:
        on_applied()
        return onSelReturn(err=f"{TXT_PHP_APT_MODULE_ERROR}  {error}", endMenu=True)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return onSelReturn(err=f"{TXT_PHP_APT_ERROR}: {error}")


class _ExtensionDraftMenu(c_menu):
    """Reuse the template review for package and source-build drafts."""

    ESC_is_quit = True

    def _template_state(self) -> tuple[set[str], dict[str, TemplateAvailability]]:
        raise NotImplementedError

    def _add_template_extensions(self, extensions: tuple[str, ...]) -> None:
        raise NotImplementedError

    def _profile_target(self) -> tuple[str, SourceBuildProfile | None]:
        raise NotImplementedError

    def _profile_items(self) -> tuple[c_menu_item, ...]:
        return (
            c_menu_item(TXT_PHP_TEMPLATE_LOAD, "t", self._load_extension_template),
            c_menu_item(TXT_PHP_PROFILE_IMPORT, "i", self._import_profile),
            c_menu_item(TXT_PHP_PROFILE_EXPORT, "x", self._export_profile),
        )

    def _accept_template(self, template: ExtensionTemplate) -> onSelReturn:
        selected, unavailable = self._template_state()
        preview = review_template_choice(template, selected, unavailable)
        if preview is None:
            return onSelReturn()
        if not preview.added:
            return onSelReturn(ok=TXT_PHP_NO_CHANGES)
        self._add_template_extensions(preview.added)
        return onSelReturn(ok=TXT_PHP_TEMPLATE_DRAFT.format(name=template.name))

    def _load_extension_template(self, item: c_menu_item) -> onSelReturn:
        try:
            catalog = load_catalog()
            if not catalog.templates:
                return onSelReturn(ok=TXT_PHP_TEMPLATE_EMPTY)
            template = choose_template(catalog, TXT_PHP_TEMPLATE_LOAD)
            return onSelReturn() if template is None else self._accept_template(template)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=str(error))

    def _import_profile(self, item: c_menu_item) -> onSelReturn:
        entered = get_input(TXT_PHP_PROFILE_PATH, accept_empty=True, clearScreen=True)
        if entered is None:
            return onSelReturn()
        path = Path(entered) if entered else selectFile(
            "/var/tmp", message=[TXT_PHP_PROFILE_PATH], filterList=r"(?i).*\.ya?ml$",
        )
        if path is None:
            return onSelReturn()
        try:
            profile = load_profile(path)
            profile.require_target(*self._profile_target())
            return self._accept_template(profile.template)
        except (ImportError, OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return onSelReturn(err=TXT_PHP_PROFILE_ERROR)

    def _export_profile(self, item: c_menu_item) -> onSelReturn:
        try:
            series, build = self._profile_target()
            selected, _ = self._template_state()
            return _save_report(render_profile(make_profile(series, selected, build=build)), ".yaml")
        except (ImportError, OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return onSelReturn(err=TXT_PHP_PROFILE_ERROR)

    @staticmethod
    def _show_report(lines: Iterable[str]) -> onSelReturn:
        cls()
        print("\n".join(lines), flush=True)
        anyKey()
        return onSelReturn()


class _PackagesMenu(_ExtensionDraftMenu):
    """Edit a desired extension selection and review APT changes before applying."""

    def __init__(self, changed: Callable[[], None]):
        super().__init__()
        self.changed = changed

    def onEnterMenu(self) -> None | onSelReturn:
        series = self._runSelItem.data
        print_processing_status(TXT_PHP_READ_APT)
        try:
            self.snapshot = read_apt_series(series)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_APT_UNAVAILABLE}: {type(error).__name__}", endMenu=True)
        self.title = f"PHP {series} / {TXT_PHP_APT_PACKAGES}"
        self.selected = set(self.snapshot.modules) & self.snapshot.installed.keys()

    @property
    def idleExitSafe(self) -> bool:
        """Only a draft identical to the installed extension set may expire."""
        if not hasattr(self, "snapshot") or not hasattr(self, "selected"):
            return False
        return self.selected == set(self.snapshot.modules) & self.snapshot.installed.keys()

    def onShowMenu(self) -> None:
        self.menu = [
            _section(TXT_PHP_PACKAGES_EXT),
            c_menu_item(TXT_PHP_EXT_SELECT, "e", self._choose_extensions,
                        atRight=f"{len(self.selected)} {TXT_PHP_SELECTED}", processingText=""),
            c_menu_item(TXT_PHP_PREVIEW, "p", self._preview),
            c_menu_item(TXT_PHP_APPLY_EXT, "a", self._apply_modules),
            c_menu_item(TXT_PHP_PKG_LIST, "l", self._list),
            _section(TXT_PHP_TEMPLATES),
            *self._profile_items(),
        ]

    def _profile_target(self) -> tuple[str, None]:
        return self.snapshot.series, None

    def _template_state(self) -> tuple[set[str], dict[str, TemplateAvailability]]:
        self.snapshot = read_apt_series(self.snapshot.series)
        prefix = f"php{self.snapshot.series}-"
        return {name.removeprefix(prefix) for name in self.selected}, self.snapshot.unavailable

    def _add_template_extensions(self, extensions: tuple[str, ...]) -> None:
        self.selected.update(self.snapshot.package(name) for name in extensions)

    def _choose_extensions(self, item: c_menu_item) -> onSelReturn:
        choices = [
            select_item(f"{name} ({self.snapshot.installed.get(name, self.snapshot.candidates.get(name, TXT_PHP_NO_CANDIDATE))})", data=name)
            for name in self.snapshot.modules
        ]
        result = select_check(TXT_PHP_SELECT_EXT, choices, tuple(self.selected),
                                   title=f"PHP {self.snapshot.series} / {TXT_PHP_APT_PACKAGES}",
                                   width=self.minMenuWidth, save_label=TXT_PHP_KEEP, clear_label=TXT_PHP_CLEAR)
        if result is not None and result.saved:
            self.selected = set(result.selected)
        return onSelReturn()

    def _preview(self, item: c_menu_item) -> onSelReturn:
        try:
            changes = review_module_changes(self.snapshot, self.selected).operations
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_PLAN_UNAVAILABLE}: {error}")
        return self._show_report(changes or (TXT_PHP_NO_CHANGES,))

    def _apply_modules(self, item: c_menu_item) -> onSelReturn:
        selected = set(self.selected)
        return _apply_apt_plan(
            lambda: review_module_changes(read_apt_series(self.snapshot.series), selected), self.changed,
        )

    def _list(self, item: c_menu_item) -> onSelReturn:
        lines = [
            *(
            f"{name}  installed={version}  cached={self.snapshot.candidates.get(name, 'not checked')}"
            for name, version in sorted(self.snapshot.installed.items())
            ),
        ]
        lines.extend((
            "",
            TXT_PHP_APT_CACHE,
            TXT_PHP_APT_MIGRATION,
        ))
        return self._show_report(lines)


class _SourceBuildMenu(_ExtensionDraftMenu):
    """Review portable requirements for a pinned, independently built runtime."""

    @property
    def idleExitSafe(self) -> bool:
        return hasattr(self, "selected") and not self.selected

    def onEnterMenu(self) -> None | onSelReturn:
        if isinstance(self._runSelItem.data, str):
            profiles = tuple(p for p in source_build_profiles(include_previous=True)
                             if p.version == self._runSelItem.data)
            if not profiles:
                return onSelReturn(err=TXT_PHP_PLAN_BLOCKED, endMenu=True)
            self.profile = profiles[0]
        else:
            profiles = source_build_profiles()
            result = select(
                TXT_PHP_SELECT_VERSION,
                [select_item(f"PHP {p.version}", data=p) for p in profiles],
                title=TXT_PHP_BUILD_DRAFT,
                processingText="",
            )
            if result is None or result.item is None:
                return onSelReturn(endMenu=True)
            self.profile = result.item.data
        self.selected: set[str] = set()
        self.title = TXT_PHP_BUILD_PROFILE.format(version=self.profile.version)
        return None

    def onShowMenu(self) -> None:
        self.menu = [
            _section(TXT_PHP_EXTENSIONS),
            c_menu_item(TXT_PHP_EXT_SELECT, "e", self._choose,
                        atRight=f"{len(self.selected)} {TXT_PHP_SELECTED}"),
            c_menu_item(TXT_PHP_PREVIEW, "p", self._plan),
            _section(TXT_PHP_TEMPLATES),
            *self._profile_items(),
        ]

    def _profile_target(self) -> tuple[str, SourceBuildProfile]:
        return self.profile.version.rsplit(".", 1)[0], self.profile

    def _template_state(self) -> tuple[set[str], dict[str, TemplateAvailability]]:
        return self.selected, self.profile.unavailable

    def _add_template_extensions(self, extensions: tuple[str, ...]) -> None:
        self.selected.update(extensions)

    def _choose(self, item: c_menu_item) -> onSelReturn:
        result = select_check(
            TXT_PHP_SELECT_EXT, [select_item(name, data=name) for name in self.profile.source_extensions],
            tuple(self.selected), title=self.title, save_label=TXT_PHP_KEEP, clear_label=TXT_PHP_CLEAR,
        )
        if result is not None and result.saved:
            self.selected = set(result.selected)
        return onSelReturn()

    def _plan(self, item: c_menu_item) -> onSelReturn:
        profile = self.profile
        extra = sorted(set(profile.source_extensions) - set(profile.extensions))
        source = (f"{TXT_PHP_MODULE_KIT}  {', '.join(extra)}",) if extra else ()
        return self._show_report((
            TXT_PHP_BUILD_PROFILE.format(version=profile.version),
            f"{TXT_PHP_BUILD_TARGETS}  {', '.join(profile.targets)}",
            f"{TXT_PHP_BUILD_SELECTED}  {', '.join(sorted(self.selected)) or TXT_PHP_NONE}",
            f"{TXT_PHP_BUILD_INCLUDED}  {', '.join(profile.extensions)}",
            *source, TXT_PHP_BUILD_DEPS, *profile.dependencies, "", TXT_PHP_BUILD_ARTIFACT,
        ))


def _sapi_usage_rows(sapi: str, usage: InstallationUsage) -> tuple[tuple[str, str], ...]:
    """Describe only the evidence collected for the selected installation and mode."""
    match = usage.registration.for_field(SAPI_REGISTRATION_FIELDS[sapi])
    panel = usage.panel_usage.get(sapi)
    if usage.ispconfig_state == "confirmed-absent":
        registration = TXT_PHP_ISPCONFIG_NOT_PRESENT
    elif panel is not None:
        registration = ", ".join(
            f"#{row.record_id}" if row.active else f"#{row.record_id} ({TXT_PHP_DISABLED})"
            for row in panel.registrations
        ) or TXT_PHP_ISPCONFIG_NOT_REGISTERED
    elif match.state == "not_registered":
        registration = TXT_PHP_ISPCONFIG_NOT_REGISTERED
    elif match.state == "registered" and match.observed is not None:
        row = match.observed
        registration = f"#{row.record_id}" if row.active else f"#{row.record_id} ({TXT_PHP_DISABLED})"
    else:
        registration = TXT_PHP_NOT_VERIFIED
    ispconfig = ("ISPConfig", registration)
    if sapi == "fpm":
        webs = usage.fpm_ispconfig_webs
        return (
            ispconfig,
            (TXT_PHP_SAPI_ISPCONFIG_WEBS, TXT_PHP_NOT_VERIFIED if webs is None else str(webs)),
            (TXT_PHP_SAPI_APACHE_VHOSTS,
             TXT_PHP_NOT_VERIFIED if usage.apache_vhosts is None else str(usage.apache_vhosts)),
        )
    if sapi == "cgi":
        webs = usage.configured_website_count(sapi)
        return (ispconfig, (TXT_PHP_SAPI_CGI_USAGE, TXT_PHP_NOT_VERIFIED if webs is None else str(webs)))
    return (ispconfig, (TXT_PHP_SAPI_CLI_JOBS, TXT_PHP_NOT_VERIFIED))


class _SapiMenu(c_menu):
    """Display the observed paths for one SAPI of a PHP series."""

    idleExitSafe = True

    ESC_is_quit = True

    sapi = ""

    def onEnterMenu(self) -> None:
        self.usage: InstallationUsage = self._runSelItem.data
        view = self.usage.installation
        self.title = c_menu_block_items([
            (f"PHP {view.series} / {self.sapi.upper()}", "c"),
            *_sapi_usage_rows(self.sapi, self.usage),
        ])
        self.menu = [
            c_menu_item(row["binary"], atRight=row.get("version") or row.get("status", "unknown"))
            for row in view.binaries if row.get("sapi") == self.sapi
        ]

        transferred = (not view.managed and view.series == "8.2" and self.sapi != "cgi"
                       and transition_present())
        self.ini = None if transferred else observed_ini(view, self.sapi)
        if transferred:
            self.menu.append(c_menu_item(TXT_PHP_APT_ACTIVE, atRight=str(CLI if self.sapi == "cli" else FPM)))
        elif self.ini is None:
            self.menu.append(c_menu_item(TXT_PHP_INI_UNVERIFIED))
        else:
            self.menu.append(c_menu_item(TXT_PHP_EDIT_INI, "i", self._edit_ini,
                                         atRight=str(self.ini.config)))

        if self.sapi in SAPI_WEBSITE_MODES:
            self.menu.append(_section(TXT_PHP_ASSIGNED_WEBS))
            websites = self.usage.configured_websites(self.sapi)
            if websites is None:
                self.menu.append(c_menu_item(TXT_PHP_NOT_VERIFIED))
            elif not websites:
                self.menu.append(c_menu_item(TXT_PHP_NO_ASSIGNED_WEBS))
            else:
                self.menu.extend(
                    c_menu_item(site.domain, atRight=TXT_PHP_SITE_ACTIVE if site.active else TXT_PHP_DISABLED)
                    for site in websites
                )

    def _edit_ini(self, item: c_menu_item) -> onSelReturn:
        target = self.ini
        view = self.usage.installation
        if target is None or not verify_loaded_ini(view, self.sapi, target):
            return onSelReturn(err=TXT_PHP_INI_UNVERIFIED)
        editor = terminal_editor()
        if editor is None:
            return onSelReturn(err=TXT_PHP_EDITOR_UNAVAILABLE)
        if not confirm(TXT_PHP_EDIT_INI_CONFIRM.format(
            sapi=self.sapi.upper(), path=target.config, editor=editor,
        ), make_cls=True):
            return onSelReturn()
        try:
            with runtime_operation("PHP Manager php.ini editor"):
                if not verify_loaded_ini(view, self.sapi, target):
                    return onSelReturn(err=TXT_PHP_INI_UNVERIFIED)
                backup, success = edit_with_backup(target.config, editor, Path("/etc/jb_sys_apps/php-ini-backups"))
        except (OSError, ManagedFsError, ValueError):
            return onSelReturn(err=TXT_PHP_INI_EDIT_FAILED)
        message = TXT_PHP_INI_BACKUP.format(backup=backup)
        if success:
            return onSelReturn(ok=message)
        return onSelReturn(err=f"{TXT_PHP_INI_EDIT_FAILED} {message}")


class _CliMenu(_SapiMenu):

    idleExitSafe = True
    sapi = "cli"


class _CgiMenu(_SapiMenu):

    idleExitSafe = True
    sapi = "cgi"


class _FpmMenu(_SapiMenu):

    idleExitSafe = True
    sapi = "fpm"

    def __init__(self):
        super().__init__()
        self._service_menu = FpmServiceMenu()

    def onEnterMenu(self) -> None:
        super().onEnterMenu()
        view = self.usage.installation
        # The same unit can be observed through more than one unit search path.
        services = {row["unit"]: row for row in view.services}
        for index, row in enumerate(services.values(), 1):
            unit = row["unit"]
            self.menu.append(c_menu_item(
                text_color(TXT_PHP_MANAGE_SERVICE, en_color.BRIGHT_MAGENTA),
                "mng" if len(services) == 1 else f"m{index}", self._service_menu,
                data=(self.usage, unit), atRight=fpm_state(row.get("state", "unknown")),
            ))
            self.menu.append(c_menu_item(unit))
        self.menu.extend(c_menu_item(row["config"]) for row in view.pools)


@dataclass(frozen=True)
class _Package:
    path: Path
    local: bool

    @property
    def source(self) -> str:
        return TXT_PHP_SOURCE_DISK if self.local else TXT_PHP_SOURCE_REMOTE


def _deployment_header(
    plan: ManagedInstallPlan, step: str, *, policy: str = "", source: str = "",
) -> c_menu_block_items:
    """Keep the selected version and prior decisions visible through the whole wizard."""
    title = c_menu_block_items([
        (text_color(step, en_color.BRIGHT_CYAN), "c"),
        (f"PHP {plan.build.version} · CLI / FPM", plan.artifact.target),
        (TXT_PHP_RELEASE_MODULES, ", ".join(plan.profile.extensions)),
    ])
    if policy:
        title.append(policy)
    if source:
        title.append((TXT_PHP_SOURCE_NAME, source))
    return title


def _choose_archive(plan: ManagedInstallPlan, policy: str = "") -> Path | None:
    path = get_input(
        TXT_PHP_INSTALL_ARTIFACT_PATH, accept_empty=True, clearScreen=True,
        titleNote=TXT_PHP_INSTALL_ARTIFACT_NOTE.format(
            version=plan.build.version, target=plan.artifact.target,
            artifact_id=plan.artifact.artifact_id, filename=release_asset_name(plan),
        ) + (f"\n{policy}" if policy else ""),
    )
    if path is None:
        return None
    return Path(path) if path else selectFile(
        "/var/tmp", message=[f"PHP {plan.build.version} · {plan.artifact.target}", policy, TXT_PHP_INSTALL_ARTIFACT_PATH],
        filterList=r"(?i).*\.(zip|tar\.gz)$",
    )


@contextmanager
def _managed_archive(plan: ManagedInstallPlan, policy: str = "") -> Iterator[_Package | None]:
    version = plan.build.version
    header = _deployment_header(plan, TXT_PHP_RELEASE_SOURCE, policy=policy)
    header.append((TXT_PHP_SOURCE_REMOTE, plan.release_tag))
    header.append(TXT_PHP_SOURCE_CHECK)
    chosen = select(None, [
        select_item(text_color(TXT_PHP_RELEASE_DOWNLOAD.format(version=version), en_color.BRIGHT_GREEN),
                    "d", "download"),
        select_item(TXT_PHP_LOCAL_ARCHIVE, "f", "file"),
    ], title=header, processingText="")
    if chosen is None or chosen.item is None:
        yield None
        return
    if chosen.item.data == "file":
        path = _choose_archive(plan, policy)
        yield _Package(path, local=True) if path is not None else None
        return
    print_processing_status(TXT_PHP_RELEASE_DOWNLOADING.format(version=version))
    with ExitStack() as stack:
        try:
            with runtime_operation("php_download_published"):
                artifact = stack.enter_context(download_managed_release(plan))
        except ManagedInstallError as error:
            if str(error) != "artifact_download":
                raise
            if not confirm(TXT_PHP_RELEASE_FALLBACK.format(version=version)):
                yield None
                return
            path = _choose_archive(plan, policy)
            yield _Package(path, local=True) if path is not None else None
            return
        yield _Package(artifact, local=False)


def _change_preview(change: Change, source: str) -> None:
    build = change.plan.build
    sites = TXT_PHP_NOT_VERIFIED if change.websites is None else ", ".join(change.websites) or "0"
    apache = TXT_PHP_NOT_VERIFIED if change.apache is None else str(change.apache)
    cls()
    print("\n".join((
        TXT_PHP_SWITCH_ROLLBACK if change.archive is None else TXT_PHP_SWITCH_UPDATE,
        text_color(f"PHP {change.origin.label}  →  {change.target.label}", en_color.BRIGHT_CYAN),
        f"{TXT_PHP_SOURCE_NAME}  {source}",
        f"{change.plan.artifact.target}  |  {TXT_PHP_SWITCH_CHECKED}",
        f"{TXT_PHP_EXTENSIONS}  {', '.join(change.target.profile.extensions)}",
        f"APCu  {change.origin.profile.apcu_version} → {change.target.profile.apcu_version}",
        f"FPM  {build.unit}  |  PID {change.pid}",
        f"{TXT_PHP_SAPI_ISPCONFIG_WEBS}  {sites}",
        f"{TXT_PHP_APACHE_VHOST_COUNT}  {apache}",
        f"HTTP  {change.probe.host + change.probe.path if change.probe else '—'}",
        f"current  {build.current}",
        TXT_PHP_SWITCH_SCOPE,
        *((f"Jailkit  {section_name(build.series)}",) if JAILKIT.is_file() else ()),
    )), flush=True)


def _transfer_preview(change: Transfer) -> None:
    base = change.baseline
    old = change.managed if change.rollback else base.runtime
    new = change.destination
    cls()
    print(TXT_PHP_APT_RETURN if change.rollback else TXT_PHP_APT_MOVE)
    print(f"PHP {old.version} → {new.version}  |  {UNIT}  |  PID {change.master}")
    print(TXT_PHP_APT_SCOPE)
    print(f"{TXT_PHP_SAPI_ISPCONFIG_WEBS}  {', '.join(base.websites or ()) or '0'}")
    print(f"{TXT_PHP_APACHE_VHOST_COUNT}  {base.apache if base.apache is not None else TXT_PHP_NOT_VERIFIED}")
    print(f"HTTP  {change.probe.host}{change.probe.path}")
    print(f"FPM   {', '.join(base.sockets)}")
    print(f"CLI   {CLI}")
    print(f"APT   {len(base.packages)}  |  {change.build / 'transition.json'}")
    for sapi in ("cli", "fpm"):
        current, planned = set(getattr(old, sapi)), set(getattr(new, sapi))
        print(f"{sapi.upper()}  {len(current)} → {len(planned)}  |  {', '.join(sorted(current & planned))}")
        for sign, delta in (("+", planned - current), ("−", current - planned)):
            if delta:
                print(f"  {sign} {', '.join(sorted(delta))}", flush=True)


class _UpdatesMenu(c_menu):
    """Review candidates separately from applying a confirmed update."""

    idleExitSafe = True

    ESC_is_quit = True

    def __init__(self, changed: Callable[[], None]) -> None:
        super().__init__()
        self.changed = changed

    def onEnterMenu(self) -> None:
        self.usage: InstallationUsage = self._runSelItem.data
        self.title = f"PHP {self.usage.installation.series} / {TXT_PHP_UPDATES}"

    def onShowMenu(self) -> None:
        view = self.usage.installation
        self.menu = [c_menu_item(TXT_PHP_CHECK_THIS, "c", self._review)]
        if view.managed:
            if view.series not in MANAGED_SERIES:
                self.menu.append(c_menu_item(TXT_PHP_NO_MANAGED_CANDIDATE))
                return
            try:
                plan = target_managed(view.series)
            except ManagedInstallError:
                self.menu.append(c_menu_item(TXT_PHP_NO_MANAGED_CANDIDATE))
                return
            self.current, self.previous = build_labels(plan.build)
            if self.current is None:
                self.menu.append(c_menu_item(TXT_PHP_INSTALL_ERRORS["receipt_check"]))
                return
            self.menu.append(c_menu_item(TXT_PHP_SWITCH_CURRENT, atRight=self.current.label))
            candidate = BuildIdentity(plan.build, plan.artifact.cli_sha256)
            if self.current == candidate:
                self.menu.append(c_menu_item(TXT_PHP_SWITCH_ERRORS["same_build"]))
            elif candidate.patch < self.current.patch:
                self.menu.append(c_menu_item(TXT_PHP_SWITCH_ERRORS["downgrade"]))
            else:
                self.menu.append(c_menu_item(TXT_PHP_SWITCH_UPDATE, "u", self._managed_change,
                                             data=candidate, atRight=candidate.label))
            if self.previous:
                self.menu.append(c_menu_item(TXT_PHP_SWITCH_ROLLBACK, "r", self._managed_change,
                                             data=self.previous, atRight=self.previous.label))
        elif view.series == "8.2" and transition_present():
            self.menu.extend([
                c_menu_item(TXT_PHP_APT_ACTIVE),
                c_menu_item("CLI", atRight=str(CLI)),
            ])
            if not retired():
                self.menu.append(c_menu_item(TXT_PHP_APT_RETURN, "r", self._transfer))
            self.menu.append(c_menu_item(TXT_PHP_RETIRE, "k", RetirementMenu(self.changed, _choose_archive)))
        else:
            self.menu.append(c_menu_item(TXT_PHP_UPGRADE, "u", self._upgrade))
            if view.series == "8.2":
                self.menu.append(c_menu_item(TXT_PHP_APT_MOVE, "m", self._transfer))

    def _transfer(self, item: c_menu_item) -> onSelReturn:
        view = self.usage.installation
        if view.managed or view.series != "8.2" or item.choice not in ("m", "r"):
            return onSelReturn(err=TXT_PHP_NO_MANAGED_CANDIDATE)
        rollback = item.choice == "r"
        try:
            if retired() or rollback != transition_present():
                raise ManagedInstallError("plan_changed")
            archive = None if rollback else _choose_archive(transition_plan())
            if not rollback and archive is None:
                return onSelReturn()
            probe = apt_probe()
            if probe is None:
                return onSelReturn()
            print_processing_status(TXT_PHP_SWITCH_REVIEW)
            with runtime_operation("php_review_apt_transfer"):
                change = review_transfer(archive, probe)
            if view.builds != (change.baseline.runtime.version,):
                raise ManagedInstallError("plan_changed")
            _transfer_preview(change)
            if not confirm(TXT_PHP_TRANSFER_CONFIRM, processingText=TXT_PHP_SWITCH_PROGRESS):
                return onSelReturn()
            with runtime_operation("php_apply_apt_transfer"):
                try:
                    apply_transfer(change)
                finally:
                    self.changed()
            return onSelReturn(ok=TXT_PHP_TRANSFER_OK.format(version=change.destination.version))
        except ManagedInstallError as error:
            return apt_failure(error)
        except (ManagedFsError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_SWITCH_ERROR} ({type(error).__name__})")
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)

    def _review(self, item: c_menu_item) -> onSelReturn:
        try:
            review = _cached_update(self.usage)
        except (OSError, ValueError, subprocess.SubprocessError):
            return onSelReturn(err=TXT_PHP_UPDATE_DATA_UNAVAILABLE)
        return _ExtensionDraftMenu._show_report(review.details)

    def _upgrade(self, item: c_menu_item) -> onSelReturn:
        series = self.usage.installation.series
        return _apply_apt_plan(
            lambda: review_upgrade(read_apt_series(series)), self.changed, when_empty=lambda: self._review(item),
        )

    def _managed_change(self, item: c_menu_item) -> onSelReturn:
        rollback = item.choice == "r"
        view = self.usage.installation
        if not view.managed or view.series not in MANAGED_SERIES or item.choice not in ("u", "r"):
            return onSelReturn(err=TXT_PHP_NO_MANAGED_CANDIDATE)
        try:
            plan = target_managed(view.series)
            if self.current is None or view.builds != (self.current.build.version,):
                raise ManagedInstallError("plan_changed")
            operation = TXT_PHP_SWITCH_ROLLBACK if rollback else TXT_PHP_SWITCH_UPDATE
            transition = f"PHP {self.current.label} → {item.data.label}"
            with (nullcontext(None) if rollback else _managed_archive(plan, transition)) as package:
                if not rollback and package is None:
                    return onSelReturn()
                archive = package.path if package else None
                source = package.source if package else TXT_PHP_SWITCH_ROLLBACK
                endpoint = get_input(TXT_PHP_SWITCH_WEB, accept_empty=True, clearScreen=True,
                                     titleNote=f"{operation}\n{transition}\n{source}\n{TXT_PHP_SWITCH_WEB_NOTE}")
                if endpoint is None:
                    return onSelReturn()
                probe = WebProbe.parse(endpoint.strip())
                print_processing_status(TXT_PHP_SWITCH_REVIEW)
                with runtime_operation("php_review_switch"):
                    change = review_change(archive, probe, series=view.series)
                if self.current != change.origin.reference or item.data != change.target.reference:
                    raise ManagedInstallError("plan_changed")
                _change_preview(change, source)
                if not confirm(TXT_PHP_SWITCH_CONFIRM, processingText=TXT_PHP_SWITCH_PROGRESS):
                    return onSelReturn()
                with runtime_operation("php_apply_switch"):
                    try:
                        apply_change(change)
                    finally:
                        self.changed()
            self.usage = next((row for row in read_installation_usage(discover_php())
                               if row.installation.managed and row.installation.series == view.series), self.usage)
            return onSelReturn(ok=TXT_PHP_SWITCH_OK.format(build=change.target.label))
        except ManagedInstallError as error:
            message = TXT_PHP_SWITCH_ERRORS.get(str(error), TXT_PHP_INSTALL_ERRORS.get(str(error), TXT_PHP_SWITCH_ERROR))
            return onSelReturn(err=f"{message} {error.detail}".rstrip())
        except (ManagedFsError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_SWITCH_ERROR} ({type(error).__name__})")
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)


class _SeriesMenu(c_menu):
    """Keep same-series binary and service observations individually visible."""

    idleExitSafe = True

    ESC_is_quit = True

    def __init__(self, changed: Callable[[], None]):
        super().__init__()
        self._sapi_menus = {"cli": _CliMenu(), "cgi": _CgiMenu(), "fpm": _FpmMenu()}
        self._packages_menu = _PackagesMenu(changed)
        self._private_modules = PrivateModulesMenu(changed)
        self._source_build_menu = _SourceBuildMenu()
        self._ispconfig_menu = _ISPConfigMenu(self._registered)
        self._changed = changed
        self._updates_menu = _UpdatesMenu(self._updated)

    def _registered(self, usage: InstallationUsage) -> None:
        self._compose(usage)
        self._changed()

    def _updated(self) -> None:
        self._refresh_series = True
        self._changed()

    def onEnterMenu(self) -> None:
        self._refresh_series = False
        self._compose(self._runSelItem.data)

    def onShowMenu(self) -> None:
        if self._refresh_series:
            self._refresh_series = False
            self._compose(self._updates_menu.usage)

    def _compose(self, usage: InstallationUsage) -> None:
        view = usage.installation
        version, binaries, services, pools = view.series, view.binaries, view.services, view.pools
        if not view.managed and version == "8.2" and retired():
            self.title = TXT_PHP_RETIRE
            self.menu = [c_menu_item(TXT_PHP_RETIRE, "k", RetirementMenu(self._changed, _choose_archive))]
            return
        label = f"PHP {version}" + (f" ({', '.join(view.builds)})" if view.builds else "")
        self.title = c_menu_block_items([
            (label, "c"),
            (TXT_PHP_ORIGIN, TXT_PHP_MANAGED if view.managed else TXT_PHP_SYSTEM),
            (TXT_PHP_ISPCONFIG_WEB_COUNT, TXT_PHP_NOT_VERIFIED if usage.ispconfig_webs is None else str(usage.ispconfig_webs)),
            (TXT_PHP_APACHE_VHOST_COUNT, TXT_PHP_NOT_VERIFIED if usage.apache_vhosts is None else str(usage.apache_vhosts)),
        ])
        self.menu = [_section(TXT_PHP_USAGE)]
        if usage.ispconfig_state == "confirmed-absent":
            self.menu.append(c_menu_item("ISPConfig", atRight=TXT_PHP_ISPCONFIG_ABSENT))
        else:
            self.menu.append(c_menu_item(TXT_PHP_ISPCONFIG_FIELDS, "i", self._ispconfig_menu,
                                         data=usage, atRight=self._registration_label(usage)))
        self.menu.append(_section(TXT_PHP_SAPIS))
        for sapi, choice in (("cli", "c"), ("cgi", "g"), ("fpm", "f")):
            observed = [row for row in binaries if row.get("sapi") == sapi]
            fpm_services, fpm_pools = (services, pools) if sapi == "fpm" else ([], [])
            if observed or fpm_services or fpm_pools:
                summary = " · ".join(f"{key}: {value}" for key, value in _sapi_usage_rows(sapi, usage))
                self.menu.append(c_menu_item(
                    sapi.upper(), choice, self._sapi_menus[sapi],
                    data=usage, atRight=summary,
                ))
            else:
                self.menu.append(c_menu_item(sapi.upper(), atRight=TXT_PHP_NOT_OBSERVED))
        self.menu.append(_section(TXT_PHP_PACKAGES_EXT))
        if view.managed:
            self.menu.append(c_menu_item(TXT_PHP_MODULE_MANAGE, "m", self._private_modules, data=view.series))
            self.menu.append(c_menu_item(TXT_PHP_BUILD_DRAFT, "b", self._source_build_menu, data=view.builds[0]))
        elif version == "8.2" and transition_present():
            self.menu.append(c_menu_item(TXT_PHP_APT_ACTIVE))
        else:
            self.menu.append(c_menu_item(TXT_PHP_EDIT_PACKAGES, "b", self._packages_menu, data=version))
        self.menu.append(c_menu_item(TXT_PHP_UPDATES, "u", self._updates_menu, data=usage))
        if view.managed:
            self.menu.append(c_menu_item(TXT_PHP_REMOVE, "r", self._remove, data=view.series,
                                         processingText=TXT_PHP_REMOVE_REVIEW))

    def _remove(self, item: c_menu_item) -> onSelReturn:
        try:
            with runtime_operation("php_remove"):
                review = review_removal(item.data)
                report = _removal_lines(review)
                if review.blockers:
                    return _ExtensionDraftMenu._show_report(report)
                cls()
                print("\n".join(report))
                if not confirm(TXT_PHP_REMOVE_CONFIRM.format(version=review.origin.build.version),
                               processingText=TXT_PHP_REMOVE_PROGRESS):
                    return onSelReturn()
                archive = apply_removal(review)
            self._changed()
            return onSelReturn(ok=TXT_PHP_REMOVE_OK.format(version=review.origin.build.version, archive=archive),
                               endMenu=True)
        except ManagedInstallError as error:
            message = TXT_PHP_REMOVE_ERRORS.get(str(error), TXT_PHP_INSTALL_ERRORS.get(str(error), str(error)))
            return onSelReturn(err=f"{message} {error.detail}".strip())
        except (ManagedFsError, OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_REMOVE_ERROR} ({type(error).__name__})")
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)

    @staticmethod
    def _registration_label(usage: InstallationUsage) -> str:
        if usage.ispconfig_state == "confirmed-absent":
            return TXT_PHP_ISPCONFIG_ABSENT
        match = usage.registration
        if match.state == "not_registered":
            return TXT_PHP_ISPCONFIG_NOT_REGISTERED
        row = match.observed
        if match.state == "registered" and row is not None:
            prefix = TXT_PHP_ISPCONFIG_REGISTERED if row.active else TXT_PHP_ISPCONFIG_DISABLED
            return f"{prefix} #{row.record_id}"
        return TXT_PHP_NOT_VERIFIED if row is None else f"{TXT_PHP_NOT_VERIFIED} #{row.record_id}"

def _removal_lines(review: Removal) -> tuple[str, ...]:
    build = review.origin.build
    rows = (
        (TXT_PHP_VERSION, f"{build.version} · {review.origin.identity}"),
        (TXT_PHP_INSTALL_PREFIX, str(build.prefix)),
        ("systemd", f"{build.unit} · {build.unit_file}"),
        (TXT_PHP_REMOVE_CONFIG, str(build.prefix / "etc")),
        (TXT_PHP_POOLS, ", ".join(str(pool) for pool in review.pools) or "—"),
        ("FPM socket", str(build.socket)),
        (TXT_PHP_REMOVE_RECEIPT, str(build.receipt)),
        *((("Jailkit", section_name(build.series)),) if JAILKIT.is_file() else ()),
        ("ISPConfig", ", ".join(f"#{id}" for id in review.registrations) or "—"),
        (TXT_PHP_ISPCONFIG_WEB_COUNT, ", ".join(review.websites) or "—"),
        (TXT_PHP_SWITCH_ROLLBACK, f"{review.previous.label} · {build.store}" if review.previous else "—"),
        (TXT_PHP_REMOVE_BACKUP, str(review.backup_directory)),
    )
    lines = [TXT_PHP_REMOVE, "", *(f"{label}  {value}" for label, value in rows), ""]
    if review.blockers:
        lines.extend(f"{TXT_PHP_REMOVE_ERRORS[obstacle.code]} {obstacle.detail}".strip()
                     for obstacle in review.blockers)
        if review.registrations:
            lines.append(TXT_PHP_REMOVE_PANEL)
    return tuple(lines)


def _registration_lines(form: RegistrationForm, *, hint: str | None = None) -> tuple[str, ...]:
    fields = form.fields
    empty_cgi = TXT_PHP_ISP_NO_CGI if form.instance and not fields.php_fastcgi_binary else None
    values = (
        ("Name", fields.name),
        ("Active", fields.active),
        ("Server", f"{form.server.name} (#{form.server.id})" if form.server else None),
        ("Client", TXT_PHP_ISP_ALL_CLIENTS if fields.client_id == 0 else fields.client_id),
        ("PHP Sort Priority", fields.sortprio),
        ("FastCGI binary", fields.php_fastcgi_binary or empty_cgi),
        ("FastCGI php.ini directory", fields.php_fastcgi_ini_dir or empty_cgi),
        ("FPM service", fields.php_fpm_init_script),
        ("FPM php.ini directory", fields.php_fpm_ini_dir),
        ("FPM pool directory", fields.php_fpm_pool_dir),
        ("FPM socket directory", fields.php_fpm_socket_dir),
        ("PHP CLI binary", fields.php_cli_binary),
        ("Jailkit section", fields.php_jk_section or (TXT_PHP_JK_MISSING if form.instance else None)),
        ("Host / UUID", f"{form.host} / {form.instance}" if form.instance else form.host),
        ("server_php_id", form.record_id),
        (TXT_PHP_ISPCONFIG_WEB_COUNT, form.web_count),
    )
    return (
        "ISPConfig / System / Additional PHP Versions",
        hint or (TXT_PHP_API_HINT if form.instance and extension_installed() else TXT_PHP_ISP_PANEL_APPLY),
        *(f"{label}  {value if value is not None else TXT_PHP_ISP_NOT_APPLICABLE}" for label, value in values),
        f"{TXT_PHP_ISP_REGISTRATION_STATE}  {form.state}",
        *((f"{TXT_PHP_ISP_DIFF}  {', '.join(form.differences)}",) if form.differences else ())
    )


class _ISPConfigMenu(c_menu):
    """Review one proposal. Only an explicit confirmation sends it to the local module."""
    ESC_is_quit = True

    def __init__(self, changed: Callable[[InstallationUsage], None] | None = None):
        super().__init__()
        self._changed = changed

    @property
    def idleExitSafe(self) -> bool:
        return getattr(self, "form", None) == getattr(self, "_original", None)

    def onEnterMenu(self) -> None:
        self.usage: InstallationUsage = self._runSelItem.data
        self._original = self.form = registration_form(self.usage)

    def onShowMenu(self) -> None:
        fields = self.form.fields
        series = self.usage.installation.series
        owned = self.usage.installation.managed and locally_owned(self.form, series)
        self.title = c_menu_block_items([
            (TXT_PHP_ISPCONFIG_FIELDS, "c"), (f"PHP {series}", fields.name),
            ("server_php_id", str(self.form.record_id or "—")),
            ("Client / PHP Sort Priority", f"{fields.client_id} / {fields.sortprio}"),
            ("Active / Jailkit", f"{fields.active} / {fields.php_jk_section or '—'}"),
        ])
        self.menu = [c_menu_item(TXT_PHP_ISPCONFIG_VALUES, "i", self._show_fields),
                     c_menu_item(TXT_PHP_ISP_PLACEMENT, "c", self._placement),
                     c_menu_item(TXT_PHP_ISP_CHECK_API, "p", self._api_review),
                     c_menu_item(TXT_PHP_EXPORT, "e", self._export)]
        if not self.usage.installation.managed:
            return
        if self.form.record_id:
            label = TXT_PHP_API_OWNED if owned else TXT_PHP_API_MANUAL
            self.title.append((TXT_PHP_API_OWNER, text_color(label, en_color.GREEN if owned else en_color.BRIGHT_YELLOW)))
            self.title.append((TXT_PHP_ISPCONFIG_WEB_COUNT, TXT_PHP_NOT_VERIFIED if self.form.web_count is None
                               else str(self.form.web_count)))
        if not extension_installed():
            self.menu.append(c_menu_item(TXT_PHP_API_MISSING))
        elif owned and self.form.web_count != 0:
            self.menu.append(c_menu_item(text_color(TXT_PHP_API_PROTECTED, en_color.BRIGHT_YELLOW)))
        elif self.form.state == "not_registered" or owned:
            self.menu.extend([
                c_menu_item(TXT_PHP_API_NAME, "n", self._name),
                c_menu_item(TXT_PHP_API_ACTIVE, "v", self._active, atRight=fields.active),
                c_menu_item(TXT_PHP_API_ACTIONS["update" if self.form.record_id else "add"], "a", self._sync),
            ])
            if self.form.record_id:
                self.menu.append(c_menu_item(TXT_PHP_API_ACTIONS["delete"], "r", self._sync))
        elif self.form.state == "registered" and self.form.record_id and not self.form.differences:
            self.menu.append(c_menu_item(TXT_PHP_API_ACTIONS["adopt"], "s", self._sync))
        else:
            self.menu.append(c_menu_item(text_color(api_message("api_target_unverified"), en_color.BRIGHT_YELLOW)))

    def _name(self, item: c_menu_item) -> onSelReturn:
        name = get_input(TXT_PHP_API_NAME, rgx=r"[a-zA-Z0-9 ._()+-]{1,100}\Z", maxLen=100,
                         titleNote=self.form.fields.name)
        if name and name.strip():
            self.form = replace(self.form, fields=replace(self.form.fields, name=name.strip()))
        return onSelReturn()

    def _active(self, item: c_menu_item) -> onSelReturn:
        value = "n" if self.form.fields.active == "y" else "y"
        self.form = replace(self.form, fields=replace(self.form.fields, active=value))
        return onSelReturn()

    @staticmethod
    def _confirm_registration(change: RegistrationChange) -> bool:
        action = TXT_PHP_API_ACTIONS[change.action]
        if change.action == "adopt":
            header = c_menu_block_items([(text_color(action, en_color.BRIGHT_CYAN), change.build.version)])
            lines = list(_registration_lines(change.proposal, hint=TXT_PHP_API_ADOPT_CHECKED))
            if change.websites:
                rows = [{"id": site.id, "domain": site.domain, "php": site.php,
                         "state": TXT_PHP_SITE_ACTIVE if site.active else TXT_PHP_DISABLED}
                        for site in change.websites]
                fields = {"id": TableField("ID"), "domain": TableField(TXT_PHP_ASSIGNED_WEBS, max_width=60),
                          "php": TableField("PHP"), "state": TableField(TXT_PHP_API_WEB_STATE)}
                lines.extend(render_table_rows(rows, fields)[0])
            lines.append(text_color(TXT_PHP_API_ADOPT_SCOPE, en_color.BRIGHT_YELLOW))
            printBlock(header, c_menu_block_items(lines), charObal="|")
        else:
            header = c_menu_block_items([
                (text_color(action, en_color.BRIGHT_CYAN), "c"),
                (f"PHP {change.build.series}", change.proposal.host),
                ("server_php_id", str(change.proposal.record_id or "—")),
                ("CLI", str(change.proposal.fields.php_cli_binary)),
            ])
            fields = {
                "field": TableField(TXT_PHP_API_FIELD, max_width=24),
                "before": TableField(TXT_PHP_MODULE_BEFORE, max_width=42),
                "after": TableField(TXT_PHP_MODULE_AFTER, max_width=42),
            }
            rows = [{"field": k, "before": old, "after": new} for k, old, new in change.changes]
            printBlock(header, c_menu_block_items([*render_table_rows(rows, fields)[0], TXT_PHP_API_SCOPE]), charObal="|")
        if change.action in ("delete", "adopt"):
            prompt = TXT_PHP_API_ADOPT_ID if change.action == "adopt" else TXT_PHP_API_TYPE_ID
            if get_input(prompt.format(id=change.proposal.record_id)) != str(change.proposal.record_id):
                return False
        if change.action == "adopt":
            return confirm(TXT_PHP_API_ADOPT_CONFIRM, processingText=TXT_PHP_API_ADOPT_PROGRESS)
        return confirm(TXT_PHP_API_CONFIRM.format(action=action), processingText=TXT_PHP_API_PROGRESS)

    def _sync(self, item: c_menu_item) -> onSelReturn:
        series = self.usage.installation.series
        try:
            with runtime_operation("php_review_registration"):
                change = review_registration(series, self.form, remove=item.choice == "r", adopt=item.choice == "s")
            if change.action != "adopt" and not change.changes:
                return onSelReturn(ok=api_message("api_record_matches"))
            if not self._confirm_registration(change):
                return onSelReturn(ok=TXT_PHP_CANCELLED)
            with runtime_operation("php_apply_registration"):
                result = apply_registration(change)
                self.usage = current_usage(series)
                self._original = self.form = registration_form(self.usage)
            if self._changed:
                self._changed(self.usage)
            if ((change.action == "delete" and self.form.state != "not_registered")
                    or (change.action != "delete" and self.form.record_id != result)):
                return onSelReturn(err=api_message("api_readback"))
            if change.action == "adopt":
                if not locally_owned(self.form, series):
                    return onSelReturn(err=api_message("api_conflict"))
                return onSelReturn(ok=TXT_PHP_API_ADOPT_DONE.format(id=result))
            return onSelReturn(ok=TXT_PHP_API_DONE.format(id=result, action=TXT_PHP_API_ACTIONS[change.action]))
        except ISPConfigApiError as error:
            return onSelReturn(err=api_message(str(error)))
        except (ManagedInstallError, ManagedFsError, OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=TXT_PHP_INSTALL_ERRORS.get(str(error), api_message("api_conflict")))
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)

    def _show_fields(self, item: c_menu_item) -> onSelReturn:
        return _ExtensionDraftMenu._show_report(_registration_lines(self.form))

    def _placement(self, item: c_menu_item) -> onSelReturn:
        if not self.form.clients:
            return onSelReturn(err=TXT_PHP_NOT_VERIFIED)
        clients = select(TXT_PHP_ISP_PLACEMENT, [
            select_item(client.name or TXT_PHP_ISP_ALL_CLIENTS, str(client.id), client.id)
            for client in self.form.clients
        ])
        if clients is None or clients.item is None:
            return onSelReturn()
        priority = get_input("PHP Sort Priority", accept_empty=True,
                             titleNote=f"{TXT_PHP_ISP_CURRENT_PRIORITY} {self.form.fields.sortprio}")
        if priority is None:
            return onSelReturn()
        try:
            value = int(priority) if priority else self.form.fields.sortprio
            self.form = self.form.with_choices(clients.item.data, value, self.form.fields.php_jk_section)
        except ValueError:
            return onSelReturn(err=TXT_PHP_ISP_PRIORITY_ERROR)
        return self._show_fields(item)

    def _api_review(self, item: c_menu_item) -> onSelReturn:
        try:
            status = review_api(self.form)
        except ISPConfigApiError as error:
            return onSelReturn(err=api_message(str(error)))
        return _ExtensionDraftMenu._show_report((
            f"ISPConfig Remote API  {api_message(status.state)}",
            f"server_php_id  {status.registration_id or TXT_PHP_ISP_NOT_APPLICABLE}",
            f"{TXT_PHP_ISP_DIFF}  {', '.join(status.differences) or '—'}",
            TXT_PHP_API_HINT if self.form.instance and extension_installed() else TXT_PHP_ISP_PANEL_APPLY,
        ))

    def _export(self, item: c_menu_item) -> onSelReturn:
        try:
            return _save_report(render_export_yaml(export_installation(self.usage, self.form)), ".yaml")
        except ISPConfigExportBlocked as exc:
            return onSelReturn(err=f"{TXT_PHP_EXPORT_BLOCKED}  {exc}")


class menu(c_menu):
    """Expose PHP inventory, guarded changes and diagnostics in SysApps."""

    idleExitSafe = True

    _VERSION_: str = "0.23.0"
    ESC_is_quit: bool = True
    minMenuWidth: int = 88

    def onEnterMenu(self) -> None:
        self.inventory: Optional[dict[str, Any]] = None
        self.inventory_error: str = ""
        self._refresh_requested = True
        self._series_menu = _SeriesMenu(self._request_refresh)
        self._diagnostics_menu = _DiagnosticsMenu()
        self._ispconfig_api_menu = ISPConfigApiMenu()
        self._ispconfig: ISPConfigInventory | None = None
        self._ispconfig_menu = ISPConfigInventoryMenu(self._request_refresh, _ExtensionDraftMenu._show_report)
        self._refreshed_at: str | None = None
        self._templates_menu = TemplatesMenu()
        self._source_build_menu = _SourceBuildMenu()
        self._usage: tuple[InstallationUsage, ...] = ()
        self._updates: tuple[_UpdateReview, ...] = ()

    def _refresh_inventory(self) -> None:
        print_processing_status(TXT_PHP_SCAN)
        try:
            self.inventory = discover_php()
            installed = self.inventory.get("ispconfig", {}).get("state") == "confirmed-present"
            self._ispconfig = read_ispconfig_inventory() if installed else None
            self._usage = read_installation_usage(self.inventory, self._ispconfig)
            self.inventory_error = ""
            self._refreshed_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
        except Exception as exc:
            # The menu must not leak arbitrary command/configuration output.
            self.inventory = None
            self._ispconfig = None
            self._usage = ()
            self.inventory_error = f"inventory_failed:{exc.__class__.__name__}"
        self._refresh_updates()

    def _refresh_updates(self) -> None:
        series = tuple(item.installation.series for item in self._usage if not item.installation.managed)
        try:
            apt = read_apt_series_batch(series)
        except (OSError, ValueError, subprocess.SubprocessError):
            apt = {}
        unknown = _UpdateReview(TXT_PHP_NOT_VERIFIED, None, (TXT_PHP_UPDATE_DATA_UNAVAILABLE,))
        updates = []
        for item in self._usage:
            view = item.installation
            try:
                update = _cached_update(item, apt.get(view.series)) if view.managed or view.series in apt else unknown
            except (OSError, ValueError, subprocess.SubprocessError):
                update = unknown
            updates.append(update)
        self._updates = tuple(updates)

    def _request_refresh(self) -> None:
        self._refresh_requested = True

    def _ensure_inventory(self) -> Optional[dict[str, Any]]:
        if self.inventory is None:
            self._refresh_inventory()
        return self.inventory

    def _title(self) -> c_menu_block_items:
        title = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        title.append((_MENU_NAME_, "c"))
        title.append((TXT_PHP_VERSION, self._VERSION_))
        if self.inventory_error:
            title.append((TXT_PHP_INVENTORY, text_color(self.inventory_error, en_color.BRIGHT_RED)))
            return title
        if self.inventory is None:
            title.append((TXT_PHP_INVENTORY, TXT_PHP_ON_REQUEST))
            return title
        title.append(("ISPConfig", str(self.inventory.get("ispconfig", {}).get("state", "unknown"))))
        title.append((TXT_PHP_INSTALLATIONS, str(len(self.inventory.get("installations", [])))))
        title.append((TXT_PHP_SERVICES, str(len(self.inventory.get("services", [])))))
        title.append((TXT_PHP_POOLS, str(len(self.inventory.get("pools", [])))))
        title.append((TXT_PHP_MODE, TXT_PHP_REVIEW_APPLY))
        return title

    def onShowMenu(self) -> None:
        if self._refresh_requested:
            self._refresh_requested = False
            self._refresh_inventory()
        self.title = self._title()
        self.menu = self._series_table()
        if self.inventory and self.inventory.get("ispconfig", {}).get("state") == "confirmed-present":
            self.menu.append(c_menu_item(TXT_PHP_PANEL_INVENTORY, "i", self._ispconfig_menu,
                                         data=self._ispconfig, processingText=""))
        if any(usage.installation.managed for usage in self._usage):
            self.menu.append(c_menu_item(TXT_PHP_JK_REVIEW, "j", self._jailkit))
        if transition_present() or retired() or has_source_backup():
            self.menu.append(c_menu_item(TXT_PHP_RETIRE, "k", RetirementMenu(self._request_refresh, _choose_archive)))
        self.menu += [
            c_menu_item(TXT_PHP_CHECK_UPDATE, "u", self._check_updates, processingText=TXT_PHP_CHECK_APT),
            c_menu_item(TXT_PHP_TEMPLATES, "t", self._templates_menu),
            c_menu_item(TXT_PHP_INSTALL_PARALLEL, "a", self._add_managed_php),
            c_menu_item(TXT_PHP_BUILD_DRAFT, "b", self._source_build_menu),
            c_menu_item(TXT_PHP_API_SETTINGS, "p", self._ispconfig_api_menu, atRight=api_configuration_status()),
            c_menu_item(TXT_PHP_DIAGNOSTICS, "d", self._diagnostics_menu, data=self),
        ]

    def _jailkit(self, item: c_menu_item) -> onSelReturn:
        """One reviewed repair for all previously installed managed CLI versions."""
        try:
            with runtime_operation("php_jailkit_review"):
                plan = review_jailkit()
            if plan is None:
                return onSelReturn(err=TXT_PHP_JK_ABSENT)
            changed = any(row.changed for row in plan.entries)
            header = c_menu_block_items([(TXT_PHP_JK_REVIEW, "c"), ("Jailkit", str(plan.before.path))])
            for row in plan.entries:
                status = text_color(TXT_PHP_JK_CHANGE, en_color.BRIGHT_YELLOW) if row.changed else text_color(
                    "OK", en_color.BRIGHT_GREEN)
                detail = "php.ini" if row.with_ini else TXT_PHP_JK_PRIVATE
                header.append((f"PHP {row.build.version}", f"{row.section} · {detail} · {status}"))
            if changed:
                header.append((TXT_PHP_JK_BACKUP, str(plan.backup.parent)))
            printBlock(header, c_menu_block_items([TXT_PHP_JK_SCOPE]), charObal="|")
            if not changed:
                return onSelReturn(ok=TXT_PHP_JK_CURRENT)
            if not confirm(TXT_PHP_JK_CONFIRM, processingText=TXT_PHP_JK_PROGRESS):
                return onSelReturn()
            with runtime_operation("php_jailkit_apply"):
                apply_jailkit(plan)
            self._request_refresh()
            return onSelReturn(ok=TXT_PHP_JK_DONE)
        except ManagedInstallError as error:
            message = TXT_PHP_INSTALL_ERRORS.get(str(error), TXT_PHP_JK_ERROR)
            return onSelReturn(err=f"{message} {error.detail}".rstrip())
        except (ManagedFsError, OSError, ValueError, RuntimeError) as error:
            return onSelReturn(err=f"{TXT_PHP_JK_ERROR} ({type(error).__name__})")
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)

    def _add_managed_php(self, item: c_menu_item) -> onSelReturn:
        """Install one available slot from the automatic release or a trusted local copy."""
        try:
            plans = []
            for series in MANAGED_SERIES:
                try:
                    plan = plan_managed_php(series)
                except ManagedInstallError:
                    continue
                plans.append(plan)
            if not plans:
                return onSelReturn(err=TXT_PHP_NO_PARALLEL_SLOT)
            selected = select(None, [
                select_item(f"PHP {plan.build.version} CLI/FPM · {plan.artifact.target}",
                            plan.build.series, plan) for plan in plans
            ], title=c_menu_block_items([
                (text_color(TXT_PHP_INSTALL_PARALLEL, en_color.BRIGHT_CYAN), "c"),
                TXT_PHP_INSTALL_SERIES, TXT_PHP_INSTALL_OPTIONS,
            ]), processingText="")
            if selected is None or selected.item is None:
                return onSelReturn()
            plan = selected.item.data
            catalog = load_catalog()
            selection: ModulePlan | None = None
            policy = f"{TXT_PHP_TEMPLATE_POLICY}  {TXT_PHP_TEMPLATE_DEFAULT}"
            if catalog.templates:
                header = _deployment_header(plan, TXT_PHP_RELEASE_PROFILE.format(version=plan.build.version))
                header.append(TXT_PHP_RELEASE_TEMPLATE_CHECK)
                profile = select(None, [
                    select_item(text_color(TXT_PHP_RELEASE_DEFAULT_PROFILE, en_color.BRIGHT_GREEN), "d"),
                    *(select_item(template.name, str(i), template) for i, template in enumerate(catalog.templates, 1)),
                ], title=header, processingText="")
                if profile is None or profile.item is None:
                    return onSelReturn()
                if isinstance(profile.item.data, ExtensionTemplate):
                    template = profile.item.data
                    print_processing_status(TXT_PHP_MODULE_RESOLVE)
                    with runtime_operation("php_module_plan"):
                        selection = resolve_modules(plan, template.extensions)
                    preview = review_template_choice(
                        template, set(plan.profile.extensions),
                        {name: TemplateAvailability.NO_REPOSITORY_CANDIDATE for name in selection.missing},
                        package=f"PHP {plan.build.version} · {plan.artifact.target}", selection=selection,
                    )
                    if preview is None:
                        return onSelReturn()
                    if selection.missing or preview.unavailable:
                        return onSelReturn(err=TXT_PHP_RELEASE_PROFILE_UNAVAILABLE)
                    policy = TXT_PHP_TEMPLATE_PREVIEW.format(name=template.name)
                    if selection.packages:
                        policy += f" · {module_source(selection)} +{len(preview.added)}"
            with _managed_archive(plan, policy) as package, ExitStack() as stack:
                if package is None:
                    return onSelReturn()
                artifact = package.path
                if selection and selection.packages:
                    print_processing_status(TXT_PHP_MODULE_FETCH)
                    with runtime_operation("php_module_download"):
                        plan = replace(plan, supplements=stack.enter_context(download_modules(selection)))
                print_processing_status(TXT_PHP_INSTALL_REVIEW)
                with runtime_operation("php_review_managed"):
                    review_managed_artifact(plan, artifact)
                build = plan.build
                cls()
                header = _deployment_header(plan, TXT_PHP_INSTALL_VERIFY, policy=policy, source=package.source)
                header.append((TXT_PHP_SOURCE_DISK, str(artifact)) if package.local
                              else (TXT_PHP_SOURCE_REMOTE, plan.release_tag))
                header.append((TXT_PHP_INSTALL_PREFIX, str(build.prefix)))
                if JAILKIT.is_file():
                    header.append(("Jailkit", section_name(build.series)))
                if selection and selection.packages:
                    header.append(text_color(TXT_PHP_MODULE_TESTED, en_color.BRIGHT_GREEN))
                    for line in wrap(", ".join(selection.modules), width=72):
                        header.append(line)
                    for row in selection.packages:
                        if row.modules[0] in ("imagick", "xdebug"):
                            header.append((row.name, row.version))
                    header.append(TXT_PHP_MODULE_SCOPE)
                header.append(("FPM", build.unit))
                header.append(("Socket", str(build.socket)))
                printBlock(header, c_menu_block_items([
                    f"CI #{plan.workflow_run} / #{plan.artifact.artifact_id}",
                    f"SHA-256  {plan.artifact.sha256}",
                    text_color(TXT_PHP_INSTALL_VERIFIED, en_color.BRIGHT_GREEN),
                    TXT_PHP_INSTALL_SCOPE,
                ]), charObal="|")
                if not confirm(TXT_PHP_INSTALL_CONFIRM.format(version=build.version),
                               processingText=TXT_PHP_INSTALL_PROGRESS):
                    return onSelReturn()
                with runtime_operation("php_install_managed"):
                    installed = install_managed_php(plan, artifact)
            self._refresh_inventory()
            self._request_refresh()
            usage = next((candidate for candidate in self._usage
                          if candidate.installation.managed and candidate.installation.series == installed.series), None)
            if usage is not None and usage.ispconfig_state == "confirmed-present":
                if extension_installed() and usage.registration.state == "not_registered":
                    if confirm(TXT_PHP_API_AFTER_INSTALL):
                        registration = _ISPConfigMenu()
                        registration.usage = usage
                        registration._original = registration.form = registration_form(usage)
                        result = registration._sync(c_menu_item(TXT_PHP_API_ACTIONS["add"], "a"))
                        if result.err:
                            return onSelReturn(err=f"{TXT_PHP_INSTALL_OK.format(version=installed.version)} {result.err}")
                        usage = registration.usage
                _ExtensionDraftMenu._show_report(_registration_lines(registration_form(usage)))
            return onSelReturn(ok=TXT_PHP_INSTALL_OK.format(version=installed.version))
        except ManagedInstallError as error:
            message = TXT_PHP_INSTALL_ERRORS.get(str(error), TXT_PHP_INSTALL_ERROR)
            return onSelReturn(err=f"{message} {error.detail}".rstrip())
        except (ManagedFsError, OSError, RuntimeError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_INSTALL_ERROR} ({type(error).__name__})")
        except KeyboardInterrupt:
            return onSelReturn(ok=TXT_PHP_CANCELLED)

    def _series_table(self) -> list[c_menu_item | None]:
        if not self._usage:
            return []
        def count_text(count: int | None) -> str:
            return "?" if count is None else str(count)

        records = []
        for usage, update in zip(self._usage, self._updates, strict=True):
            view = usage.installation
            prefix = TXT_PHP_MANAGED if view.managed else "PHP"
            counts = []
            for sapi in SAPI_REGISTRATION_FIELDS:
                registered = count_text(usage.registration_counts.get(sapi))
                counts.append(
                    f"{registered}/{count_text(usage.configured_website_count(sapi))}"
                    if sapi in SAPI_WEBSITE_MODES else registered,
                )
            records.append((f"{prefix} {view.series}", *counts, ", ".join(view.builds) or "?",
                            update.status, update.version or "—"))

        status_colors = {
            TXT_PHP_TABLE_CURRENT: en_color.BRIGHT_GREEN,
            TXT_PHP_TABLE_UPDATE: en_color.BRIGHT_YELLOW,
            TXT_PHP_TABLE_PACKAGE_UPDATE: en_color.BRIGHT_YELLOW,
            TXT_PHP_SWITCH_AVAILABLE: en_color.BRIGHT_YELLOW,
        }

        def color_count(_raw: object, formatted: str) -> str:
            return "/".join(text_color(count, en_color.BRIGHT_BLACK) if count == "0" else count
                            for count in formatted.split("/"))

        def color_status(_raw: object, formatted: str) -> str:
            color = status_colors.get(formatted)
            return text_color(formatted, color) if color is not None else formatted

        fields = {
            "name": TableField(TXT_PHP_TABLE_NAME),
            "fpm": TableField("FPM (R/W)", on_done=color_count),
            "cli": TableField("CLI (R)", on_done=color_count),
            "cgi": TableField("CGI (R/W)", on_done=color_count),
            "version": TableField(TXT_PHP_VERSION),
            "status": TableField(TXT_PHP_TABLE_STATUS, on_done=color_status),
            "target": TableField(TXT_PHP_TABLE_TARGET),
        }
        rendered, _ = render_table_rows(records, fields)
        heading, *rows = rendered
        series_items = []
        for row, usage in zip(rows, self._usage, strict=True):
            view = usage.installation
            choice = f"m{view.series}" if view.managed else view.series
            series_items.append(c_menu_item(row, choice, self._series_menu, data=usage))
        return [c_menu_item(text_color(heading, en_color.BRIGHT_CYAN)), *series_items,
                c_menu_item(TXT_PHP_TABLE_LEGEND), None]

    def _check_updates(self, item: c_menu_item) -> onSelReturn:
        self._refresh_updates()
        lines = [TXT_PHP_UPDATES_BY_SERIES, ""]
        for usage, update in zip(self._usage, self._updates, strict=True):
            view = usage.installation
            origin = TXT_PHP_MANAGED if view.managed else TXT_PHP_APT_PACKAGES
            lines.append(f"PHP {view.series}  ({origin})")
            lines.extend(f"  {detail}" for detail in update.details)
        lines.extend(("", TXT_PHP_APT_SOURCE_NOTE, TXT_PHP_SAVE_BEFORE_MIGRATION))
        return self._show_text("\n".join(lines))

    def _show_text(self, text: str) -> onSelReturn:
        cls()
        print(text, flush=True)
        anyKey()
        return onSelReturn()

    def refresh_inventory(self, selItem: c_menu_item) -> onSelReturn:
        self._refresh_inventory()
        if self.inventory is None:
            return onSelReturn().errRet(self.inventory_error)
        return onSelReturn(ok=TXT_PHP_REFRESHED)

    def show_inventory(self, selItem: c_menu_item) -> onSelReturn:
        inventory = self._ensure_inventory()
        if inventory is None:
            return onSelReturn().errRet(self.inventory_error)
        return _save_report(as_json(usage_inventory(inventory, self._usage)), ".json")

    def _select_version(self, template: dict[str, Any]) -> Optional[str]:
        options = [
            select_item(
                f"PHP {version} ({record['lifecycle']})",
                version,
                version,
            )
            for version, record in template["catalog"].items()
        ]
        result = select(
            TXT_PHP_SELECT_VERSION,
            options,
            self.minMenuWidth,
            title=_MENU_NAME_,
        )
        if result is None or result.item is None:
            return None
        return str(result.item.data)

    def show_plan(self, selItem: c_menu_item) -> onSelReturn:
        try:
            template = load_template(default_template_path())
            version = self._select_version(template)
            if version is None:
                return onSelReturn().errRet(TXT_PHP_CANCELLED)
            inventory = self._ensure_inventory()
            if inventory is None:
                return onSelReturn().errRet(self.inventory_error)
            plan = build_dependency_plan(
                template,
                version,
                detect_platform(),
                collect_observed_versions(inventory),
                allow_legacy=False,
            )
            return self._show_text(json.dumps(plan, indent=2, ensure_ascii=False, sort_keys=True))
        except (TemplateValidationError, DependencyPlanError, ValueError) as exc:
            return onSelReturn().errRet(f"{TXT_PHP_PLAN_BLOCKED}: {exc}")


class _DiagnosticsMenu(c_menu):
    """Local refresh and explicit export of the sanitized PHP inventory."""

    idleExitSafe = True

    ESC_is_quit = True

    def onEnterMenu(self) -> None:
        self.root: menu = self._runSelItem.data

    def onShowMenu(self) -> None:
        self.title = c_menu_block_items([
            (TXT_PHP_DIAGNOSTICS, "c"),
            (TXT_PHP_INVENTORY, self.root._refreshed_at or TXT_PHP_NOT_VERIFIED),
        ])
        self.menu = [
            c_menu_item(TXT_PHP_JSON, "j", self.root.show_inventory),
            c_menu_item(TXT_PHP_BUILD_REQ, "p", self.root.show_plan),
            c_menu_item(TXT_PHP_REFRESH, "r", self.root.refresh_inventory, processingText=""),
        ]
