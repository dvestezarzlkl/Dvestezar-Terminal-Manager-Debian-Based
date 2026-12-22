"""PHP inventory, ISPConfig review, and guarded package and service menus."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Iterable
from typing import Any, Optional

from libs.JBLibs.c_menu import (
    c_menu,
    c_menu_block_items,
    c_menu_item,
    c_menu_title_label,
    onSelReturn,
)
from libs.JBLibs.input import anyKey, confirm, select, select_check, select_item
from libs.JBLibs.systemdService import ServiceAction, c_service, run_service_action
from libs.JBLibs.term import cls, en_color, print_processing_status, text_color
from libs.app.php_manager.apt_review import (
    AptTransaction, apply_reviewed_transaction, read_apt_series, review_module_changes, review_upgrade, update_summary,
)
from libs.app.php_manager.catalog import collect_observed_versions, detect_platform
from libs.app.php_manager.discovery import as_json, discover_php
from libs.app.php_manager.extension_templates import (
    TemplateAvailability, load_catalog,
)
from libs.app.php_manager.source_builds import source_build_profiles
from libs.app.php_manager.ispconfig_export import (
    ISPConfigExportBlocked,
    build_ispconfig_export,
    render_export_yaml,
)
from libs.app.php_manager.installation_usage import InstallationUsage, read_installation_usage, usage_inventory
from libs.app.php_manager.managed_inventory import read_managed_builds
from libs.app.php_manager.planning import DependencyPlanError, build_dependency_plan
from libs.app.php_manager.template import (
    TemplateValidationError,
    default_template_path,
    load_template,
)
from libs.app.menu_service_controls import service_items
from libs.app.runtime_lock import runtime_operation
from libs.JBLibs.helper import loadLng
from .lng.default import *
from .template_menu import TemplatesMenu, choose_template, review_template_choice

loadLng()


_MENU_NAME_: str = TXT_PHP_MENU


class _ExtensionDraftMenu(c_menu):
    """Reuse the template review for package and source-build drafts."""

    ESC_is_quit = True

    def _template_state(self) -> tuple[set[str], dict[str, TemplateAvailability]]:
        raise NotImplementedError

    def _add_template_extensions(self, extensions: tuple[str, ...]) -> None:
        raise NotImplementedError

    def _load_extension_template(self, item: c_menu_item) -> onSelReturn:
        try:
            catalog = load_catalog()
            if not catalog.templates:
                return onSelReturn(ok=TXT_PHP_TEMPLATE_EMPTY)
            template = choose_template(catalog, TXT_PHP_TEMPLATE_LOAD)
            if template is None:
                return onSelReturn()
            selected, unavailable = self._template_state()
            preview = review_template_choice(template, selected, unavailable)
            if preview is None:
                return onSelReturn()
            if not preview.added:
                return onSelReturn(ok=TXT_PHP_NO_CHANGES)
            self._add_template_extensions(preview.added)
            return onSelReturn(ok=TXT_PHP_TEMPLATE_DRAFT.format(name=template.name))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=str(error))

    @staticmethod
    def _show_report(lines: Iterable[str]) -> onSelReturn:
        cls()
        print("\n".join(lines), flush=True)
        anyKey()
        return onSelReturn()


class _PackagesMenu(_ExtensionDraftMenu):
    """Edit a desired extension selection and review APT changes before applying."""

    ESC_is_quit = True

    def onEnterMenu(self) -> None | onSelReturn:
        series = self._runSelItem.data
        print_processing_status(TXT_PHP_READ_APT)
        try:
            self.snapshot = read_apt_series(series)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_APT_UNAVAILABLE}: {type(error).__name__}", endMenu=True)
        self.title = f"PHP {series} / {TXT_PHP_APT_PACKAGES}"
        self.selected = set(self.snapshot.modules) & self.snapshot.installed.keys()

    def onShowMenu(self) -> None:
        self.menu = [
            c_menu_item(TXT_PHP_EXT_SELECT, "e", self._choose_extensions,
                        atRight=f"{len(self.selected)} {TXT_PHP_SELECTED}", processingText=""),
            c_menu_item(TXT_PHP_PREVIEW, "p", self._preview),
            c_menu_item(TXT_PHP_APPLY_EXT, "a", self._apply_modules),
            c_menu_item(TXT_PHP_UPGRADE, "u", self._upgrade),
            c_menu_item(TXT_PHP_PKG_LIST, "l", self._list),
            None,
            c_menu_item(TXT_PHP_TEMPLATE_LOAD, "t", self._load_extension_template),
        ]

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
        return self._apply(lambda: review_module_changes(read_apt_series(self.snapshot.series), selected))

    def _upgrade(self, item: c_menu_item) -> onSelReturn:
        return self._apply(lambda: review_upgrade(read_apt_series(self.snapshot.series)))

    def _apply(self, rebuild: Callable[[], AptTransaction]) -> onSelReturn:
        try:
            transaction = rebuild()
            if not transaction.operations:
                return onSelReturn(ok=TXT_PHP_NO_UPGRADE)
            cls()
            print("\n".join(transaction.operations), flush=True)
            if not confirm(TXT_PHP_APT_CONFIRM):
                return onSelReturn(ok=TXT_PHP_APT_CANCEL)
            with runtime_operation("PHP Manager APT transaction"):
                backup = apply_reviewed_transaction(transaction, rebuild)
            self.snapshot = read_apt_series(transaction.series)
            self.selected = set(self.snapshot.modules) & self.snapshot.installed.keys()
            return onSelReturn(ok=f"{TXT_PHP_APT_OK} {backup}", endMenu=True)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            return onSelReturn(err=f"{TXT_PHP_APT_ERROR}: {error}")

    def _list(self, item: c_menu_item) -> onSelReturn:
        lines = [
            update_summary(self.snapshot), "",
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

    def onEnterMenu(self) -> None | onSelReturn:
        if isinstance(self._runSelItem.data, str):
            profiles = tuple(p for p in source_build_profiles() if p.version == self._runSelItem.data)
            if not profiles:
                return onSelReturn(err=TXT_PHP_PLAN_BLOCKED, endMenu=True)
            self.profile = profiles[0]
        else:
            profiles = source_build_profiles()
            result = select(
                TXT_PHP_SELECT_VERSION,
                [select_item(f"PHP {p.version}", data=p) for p in profiles],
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
            c_menu_item(TXT_PHP_EXT_SELECT, "e", self._choose,
                        atRight=f"{len(self.selected)} {TXT_PHP_SELECTED}"),
            c_menu_item(TXT_PHP_TEMPLATE_LOAD, "t", self._load_extension_template),
            c_menu_item(TXT_PHP_PREVIEW, "p", self._plan),
        ]

    def _template_state(self) -> tuple[set[str], dict[str, TemplateAvailability]]:
        return self.selected, self.profile.unavailable

    def _add_template_extensions(self, extensions: tuple[str, ...]) -> None:
        self.selected.update(extensions)

    def _choose(self, item: c_menu_item) -> onSelReturn:
        result = select_check(
            TXT_PHP_SELECT_EXT, [select_item(name, data=name) for name in self.profile.extensions],
            tuple(self.selected), title=self.title, save_label=TXT_PHP_KEEP, clear_label=TXT_PHP_CLEAR,
        )
        if result is not None and result.saved:
            self.selected = set(result.selected)
        return onSelReturn()

    def _plan(self, item: c_menu_item) -> onSelReturn:
        profile = self.profile
        return self._show_report((
            TXT_PHP_BUILD_PROFILE.format(version=profile.version),
            f"{TXT_PHP_BUILD_TARGETS}  {', '.join(profile.targets)}",
            f"{TXT_PHP_BUILD_SELECTED}  {', '.join(sorted(self.selected)) or TXT_PHP_NONE}",
            f"{TXT_PHP_BUILD_INCLUDED}  {', '.join(profile.extensions)}",
            TXT_PHP_BUILD_DEPS, *profile.dependencies, "", TXT_PHP_BUILD_ARTIFACT,
        ))


class _SapiMenu(c_menu):
    """Display the observed paths for one SAPI of a PHP series."""

    ESC_is_quit = True

    sapi = ""

    def onEnterMenu(self) -> None:
        version, binaries, self.services, self.pools = self._runSelItem.data
        self.title = f"PHP {version} / {self.sapi.upper()}"
        self.menu = [
            c_menu_item(row["binary"], atRight=row.get("version") or row.get("status", "unknown"))
            for row in binaries
        ]


class _CliMenu(_SapiMenu):
    sapi = "cli"


class _CgiMenu(_SapiMenu):
    sapi = "cgi"


class _ManagedServiceMenu(c_menu):
    """PHP binding for the shared SysApps/JBLibs lifecycle controls."""

    ESC_is_quit = True

    def onEnterMenu(self) -> None | onSelReturn:
        self.unit = self._runSelItem.data
        self.service = self._service()
        if self.service is None:
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP, endMenu=True)
        return None

    def _service(self) -> c_service | None:
        return (c_service(self.unit)
                if any(build.unit == self.unit for build in read_managed_builds()) else None)

    def onShowMenu(self) -> None:
        status = self.service.status()
        title = c_menu_block_items()
        title.append((self.unit, "c"))
        title.append((TXT_PHP_STATUS, f"{status.ActiveState} / {status.SubState}" if status else TXT_PHP_UNKNOWN))
        self.title = title
        self.menu = []
        if status is not None:
            title.append((TXT_PHP_START_AT_BOOT, TXT_PHP_ENABLED if self.service.enabled(status) else TXT_PHP_DISABLED))
            keys = {ServiceAction.START: "o", ServiceAction.STOP: "o", ServiceAction.RESTART: "r",
                    ServiceAction.ENABLE: "ena", ServiceAction.DISABLE: "dis"}
            self.menu = service_items(self.service, status, {
                action: (self._action_label(action), keys[action], self._apply) for action in ServiceAction
            })

    @staticmethod
    def _action_label(action: ServiceAction) -> str:
        return {
            ServiceAction.START: TXT_PHP_SVC_START, ServiceAction.STOP: TXT_PHP_SVC_STOP,
            ServiceAction.RESTART: TXT_PHP_SVC_RESTART, ServiceAction.ENABLE: TXT_PHP_SVC_ENABLE,
            ServiceAction.DISABLE: TXT_PHP_SVC_DISABLE,
        }[action]

    def _apply(self, item: c_menu_item) -> onSelReturn:
        action = item.data
        if not isinstance(action, ServiceAction):
            return onSelReturn(err=TXT_PHP_SERVICE_INVALID)
        note = (TXT_PHP_SERVICE_IMPACT
                if action in (ServiceAction.STOP, ServiceAction.RESTART) else "")
        label = self._action_label(action)
        if not confirm(f"{label} {self.unit}?{note}"):
            return onSelReturn(ok=TXT_PHP_SERVICE_CANCEL)
        service = self._service()
        if service is None:
            return onSelReturn(err=TXT_PHP_SERVICE_OWNERSHIP)
        with runtime_operation(f"PHP-FPM {action.value}"):
            verified = run_service_action(service, action)
        return (onSelReturn(ok=f"{label}: {TXT_PHP_SVC_OK}") if verified
                else onSelReturn(err=f"{TXT_PHP_SVC_ERROR}: {label.lower()}"))


class _FpmMenu(_SapiMenu):
    sapi = "fpm"

    def __init__(self):
        super().__init__()
        self._service_menu = _ManagedServiceMenu()

    def onEnterMenu(self) -> None:
        super().onEnterMenu()
        self.menu.extend(
            c_menu_item(row["unit"], f"s{index}",
                        self._service_menu if row.get("managed") else self._service_status,
                        data=row["unit"],
                        atRight=row.get("state", "unknown"))
            for index, row in enumerate(self.services, 1)
        )
        self.menu.extend(c_menu_item(row["config"]) for row in self.pools)

    def _service_status(self, item: c_menu_item) -> onSelReturn:
        status = c_service(item.data).status()
        if status is None:
            return onSelReturn(err=TXT_PHP_SERVICE_UNAVAILABLE)
        return onSelReturn(ok=f"{item.data}: {status.ActiveState} / {status.SubState}")


class _SeriesMenu(c_menu):
    """Keep same-series binary and service observations individually visible."""

    ESC_is_quit = True

    def __init__(self):
        super().__init__()
        self._sapi_menus = {"cli": _CliMenu(), "cgi": _CgiMenu(), "fpm": _FpmMenu()}
        self._packages_menu = _PackagesMenu()
        self._source_build_menu = _SourceBuildMenu()

    def onEnterMenu(self) -> None:
        usage: InstallationUsage = self._runSelItem.data
        view = usage.installation
        version, binaries, services, pools = view.series, view.binaries, view.services, view.pools
        label = f"PHP {version}" + (f" ({', '.join(view.builds)})" if view.builds else "")
        self.title = c_menu_block_items([
            (label, "c"),
            (TXT_PHP_ISPCONFIG_WEB_COUNT, TXT_PHP_NOT_VERIFIED if usage.ispconfig_webs is None else str(usage.ispconfig_webs)),
            (TXT_PHP_APACHE_VHOST_COUNT, TXT_PHP_NOT_VERIFIED if usage.apache_vhosts is None else str(usage.apache_vhosts)),
        ])
        fields = view.fields
        registration = self._registration_label(usage)
        self.menu = [c_menu_item(TXT_PHP_ISPCONFIG_FIELDS, "i", self._show_fields,
                                 data=fields, atRight=registration)]
        for sapi, choice in (("cli", "c"), ("cgi", "g"), ("fpm", "f")):
            observed = [row for row in binaries if row.get("sapi") == sapi]
            fpm_services, fpm_pools = (services, pools) if sapi == "fpm" else ([], [])
            if observed or fpm_services or fpm_pools:
                self.menu.append(c_menu_item(
                    sapi.upper(), choice, self._sapi_menus[sapi],
                    data=(version, observed, fpm_services, fpm_pools), atRight=TXT_PHP_OBSERVED,
                ))
            else:
                self.menu.append(c_menu_item(sapi.upper(), atRight=TXT_PHP_NOT_OBSERVED))
        if view.managed:
            self.menu.append(c_menu_item(TXT_PHP_BUILD_DRAFT, "b", self._source_build_menu, data=view.builds[0]))
        else:
            self.menu.append(c_menu_item(TXT_PHP_PACKAGES_EXT, "b", self._packages_menu, data=version))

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

    def _show_fields(self, item: c_menu_item) -> onSelReturn:
        labels = {
            "php_cli_binary": TXT_PHP_CLI_BINARY,
            "php_fastcgi_binary": TXT_PHP_CGI_BINARY,
            "php_fastcgi_ini_dir": TXT_PHP_CGI_INI,
            "php_fpm_init_script": TXT_PHP_FPM_SERVICE,
            "php_fpm_ini_dir": TXT_PHP_FPM_INI,
            "php_fpm_pool_dir": TXT_PHP_FPM_POOL,
            "php_fpm_socket_dir": TXT_PHP_FPM_SOCKET,
        }
        cls()
        print("ISPConfig / System / Additional PHP Versions")
        for field in labels:
            print(f"{labels[field]}: {item.data.get(field, TXT_PHP_NOT_VERIFIED)}")
        anyKey()
        return onSelReturn()


class menu(c_menu):
    """Expose the PHP Manager review paths in the regular SysApps menu."""

    _VERSION_: str = "0.5.0"
    ESC_is_quit: bool = True
    minMenuWidth: int = 88

    def onEnterMenu(self) -> None:
        self.inventory: Optional[dict[str, Any]] = None
        self.inventory_error: str = ""
        self._refresh_requested = True
        self._series_menu = _SeriesMenu()
        self._templates_menu = TemplatesMenu()
        self._source_build_menu = _SourceBuildMenu()
        self._usage: tuple[InstallationUsage, ...] = ()

    def _refresh_inventory(self) -> None:
        print_processing_status(TXT_PHP_SCAN)
        try:
            self.inventory = discover_php()
            self._usage = read_installation_usage(self.inventory)
            self.inventory_error = ""
        except Exception as exc:
            # The menu must not leak arbitrary command/configuration output.
            self.inventory = None
            self._usage = ()
            self.inventory_error = f"inventory_failed:{exc.__class__.__name__}"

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
        versions = tuple(sorted({usage.installation.series for usage in self._usage if not usage.installation.managed}))
        series_items = []
        for usage in self._usage:
            view = usage.installation
            prefix = TXT_PHP_MANAGED if view.managed else "PHP"
            choice = f"m{view.series}" if view.managed else view.series
            series_items.append(c_menu_item(f"{prefix} {view.series}", choice, self._series_menu,
                                            data=usage, atRight=", ".join(view.builds)))
        self.menu = series_items + [
            c_menu_title_label(text_color(TXT_PHP_REVIEW, en_color.BRIGHT_CYAN)),
            c_menu_item(TXT_PHP_TEMPLATES, "t", self._templates_menu),
            c_menu_item(TXT_PHP_BUILD_DRAFT, "b", self._source_build_menu),
            c_menu_item(TXT_PHP_JSON, "j", self.show_inventory,
                        processingText=TXT_PHP_OPEN_JSON),
            c_menu_item(TXT_PHP_BUILD_REQ, "p", self.show_plan,
                        processingText=TXT_PHP_BUILD_PROGRESS),
            c_menu_item(TXT_PHP_CHECK_UPDATE, "u", self._check_updates,
                        data=tuple(sorted(versions)), processingText=TXT_PHP_CHECK_APT),
            c_menu_item(TXT_PHP_EXPORT, "e", self.show_export,
                        processingText=TXT_PHP_EXPORT_PROGRESS),
            None,
            c_menu_item(TXT_PHP_REFRESH, "r", self.refresh_inventory,
                        processingText=""),
        ]

    def _check_updates(self, item: c_menu_item) -> onSelReturn:
        lines = [TXT_PHP_UPDATES_BY_SERIES, ""]
        for series in item.data:
            try:
                status = update_summary(read_apt_series(series))
            except (OSError, ValueError, subprocess.SubprocessError):
                status = TXT_PHP_APT_DATA_UNAVAILABLE
            lines.append(f"PHP {series}: {status}")
        lines.extend(("", TXT_PHP_APT_SOURCE_NOTE,
                      TXT_PHP_SAVE_BEFORE_MIGRATION,
                      TXT_PHP_MANAGED_PREFIX))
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
        return self._show_text(as_json(usage_inventory(inventory, self._usage)))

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

    def show_export(self, selItem: c_menu_item) -> onSelReturn:
        try:
            template = load_template(default_template_path())
            version = self._select_version(template)
            if version is None:
                return onSelReturn().errRet(TXT_PHP_CANCELLED)
            inventory = self._ensure_inventory()
            if inventory is None:
                return onSelReturn().errRet(self.inventory_error)
            export = build_ispconfig_export(inventory, version)
            return self._show_text(render_export_yaml(export))
        except (TemplateValidationError, ISPConfigExportBlocked, ValueError) as exc:
            return onSelReturn().errRet(f"{TXT_PHP_EXPORT_BLOCKED}: {exc}")
