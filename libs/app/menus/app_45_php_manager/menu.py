"""Read-only PHP Manager menu wrapper."""

from __future__ import annotations

import json
from typing import Any, Optional

from libs.JBLibs.c_menu import (
    c_menu,
    c_menu_block_items,
    c_menu_item,
    c_menu_title_label,
    onSelReturn,
)
from libs.JBLibs.input import anyKey, select, select_item
from libs.JBLibs.systemdService import c_service
from libs.JBLibs.term import cls, en_color, print_processing_status, text_color
from libs.app.php_manager.catalog import collect_observed_versions, detect_platform, minor_version
from libs.app.php_manager.discovery import as_json, discover_php, observe_fpm_service
from libs.app.php_manager.ispconfig_export import (
    ISPConfigExportBlocked,
    build_ispconfig_export,
    render_export_yaml,
)
from libs.app.php_manager.ispconfig_registration import field_values, read_registrations, registration_status
from libs.app.php_manager.planning import DependencyPlanError, build_dependency_plan
from libs.app.php_manager.template import (
    TemplateValidationError,
    default_template_path,
    load_template,
)


_MENU_NAME_: str = "PHP Manager"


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


class _FpmMenu(_SapiMenu):
    sapi = "fpm"

    def onEnterMenu(self) -> None:
        super().onEnterMenu()
        self.menu.extend(
            c_menu_item(row["unit"], f"s{index}", self._service_status, data=row["unit"],
                        atRight=row.get("state", "unknown"))
            for index, row in enumerate(self.services, 1)
        )
        self.menu.extend(c_menu_item(row["config"]) for row in self.pools)

    def _service_status(self, item: c_menu_item) -> onSelReturn:
        status = next((row for row in c_service.s_units(item.data) if row.unit == item.data), None)
        if status is not None:
            return onSelReturn(ok=f"{item.data}: {status.active} / {status.sub}")
        # Older JBLibs cannot instantiate dotted unit names and may omit rows
        # with space-separated descriptions. Reuse the inventory's bounded probe.
        observation = observe_fpm_service(item.data)
        if observation is None:
            return onSelReturn(err="FPM service status unavailable.")
        return onSelReturn(ok=f"{item.data}: {observation.get('active_state', 'unknown')} / "
                          f"{observation.get('sub_state', 'unknown')}")


class _SeriesMenu(c_menu):
    """Keep same-series binary and service observations individually visible."""

    ESC_is_quit = True

    def __init__(self):
        super().__init__()
        self._sapi_menus = {"cli": _CliMenu(), "cgi": _CgiMenu(), "fpm": _FpmMenu()}

    def onEnterMenu(self) -> None:
        version, inventory, records = self._runSelItem.data
        self.title = f"PHP {version}"
        binaries = [row for row in inventory.get("installations", [])
                    if minor_version(row.get("version")) == version]
        services = [row for row in inventory.get("services", [])
                    if minor_version(row.get("php_version")) == version]
        pools = [row for row in inventory.get("pools", [])
                 if minor_version(row.get("php_version")) == version]
        fields = field_values(binaries, services, pools)
        state = inventory.get("ispconfig", {}).get("state")
        registration = ("ISPConfig absent" if state == "confirmed-absent"
                        else registration_status(fields, records))
        self.menu = [c_menu_item("ISPConfig fields", "i", self._show_fields,
                                 data=fields, atRight=registration)]
        for sapi, choice in (("cli", "c"), ("cgi", "g"), ("fpm", "f")):
            observed = [row for row in binaries if row.get("sapi") == sapi]
            fpm_services, fpm_pools = (services, pools) if sapi == "fpm" else ([], [])
            if observed or fpm_services or fpm_pools:
                self.menu.append(c_menu_item(
                    sapi.upper(), choice, self._sapi_menus[sapi],
                    data=(version, observed, fpm_services, fpm_pools), atRight="Observed",
                ))
            else:
                self.menu.append(c_menu_item(sapi.upper(), atRight="Not observed"))

    def _show_fields(self, item: c_menu_item) -> onSelReturn:
        labels = {
            "php_cli_binary": "CLI binary",
            "php_fastcgi_binary": "FastCGI binary",
            "php_fastcgi_ini_dir": "FastCGI php.ini directory",
            "php_fpm_init_script": "PHP-FPM service",
            "php_fpm_ini_dir": "PHP-FPM php.ini directory",
            "php_fpm_pool_dir": "PHP-FPM pool directory",
            "php_fpm_socket_dir": "PHP-FPM socket directory",
        }
        cls()
        print("ISPConfig / System / Additional PHP Versions")
        for field in labels:
            print(f"{labels[field]}: {item.data.get(field, 'Not verified')}")
        anyKey()
        return onSelReturn()


class menu(c_menu):
    """Expose the PHP Manager review paths in the regular SysApps menu."""

    _VERSION_: str = "0.2.1"
    ESC_is_quit: bool = True
    minMenuWidth: int = 88

    def onEnterMenu(self) -> None:
        self.inventory: Optional[dict[str, Any]] = None
        self.inventory_error: str = ""
        self._refresh_requested = True
        self._series_menu = _SeriesMenu()
        self._registrations = None

    def _refresh_inventory(self) -> None:
        print_processing_status("Scanning PHP installations, FPM and ISPConfig…")
        try:
            self.inventory = discover_php()
            self._registrations = (read_registrations()
                                   if self.inventory.get("ispconfig", {}).get("state") == "confirmed-present"
                                   else None)
            self.inventory_error = ""
        except Exception as exc:
            # The menu must not leak arbitrary command/configuration output.
            self.inventory = None
            self._registrations = None
            self.inventory_error = f"inventory_failed:{exc.__class__.__name__}"

    def _ensure_inventory(self) -> Optional[dict[str, Any]]:
        if self.inventory is None:
            self._refresh_inventory()
        return self.inventory

    def _title(self) -> c_menu_block_items:
        title = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        title.append((_MENU_NAME_, "c"))
        title.append(("Version", self._VERSION_))
        if self.inventory_error:
            title.append(("Inventory", text_color(self.inventory_error, en_color.BRIGHT_RED)))
            return title
        if self.inventory is None:
            title.append(("Inventory", "Loaded on request"))
            return title
        title.append(("ISPConfig", str(self.inventory.get("ispconfig", {}).get("state", "unknown"))))
        title.append(("PHP installations", str(len(self.inventory.get("installations", [])))))
        title.append(("FPM services", str(len(self.inventory.get("services", [])))))
        title.append(("FPM pools", str(len(self.inventory.get("pools", [])))))
        title.append(("Mode", "read-only"))
        return title

    def onShowMenu(self) -> None:
        if self._refresh_requested:
            self._refresh_requested = False
            self._refresh_inventory()
        self.title = self._title()
        inventory = self.inventory or {}
        versions = {
            version
            for key, field in (("installations", "version"), ("services", "php_version"),
                               ("pools", "php_version"))
            for row in inventory.get(key, [])
            if (version := minor_version(row.get(field))) is not None
        }
        series_items = [
            c_menu_item(f"PHP {version}", version, self._series_menu,
                        data=(version, inventory, self._registrations))
            for version in sorted(versions, key=lambda version: tuple(map(int, version.split("."))))
        ]
        self.menu = series_items + [
            c_menu_title_label(text_color("Read-only review", en_color.BRIGHT_CYAN)),
            c_menu_item("Show inventory JSON", "j", self.show_inventory,
                        processingText="Opening PHP inventory…"),
            c_menu_item("Build dependency plan", "p", self.show_plan,
                        processingText="Preparing PHP dependency plan…"),
            c_menu_item("Build ISPConfig export", "e", self.show_export,
                        processingText="Preparing PHP ISPConfig export…"),
            None,
            c_menu_item("Refresh inventory", "r", self.refresh_inventory,
                        processingText=""),
        ]

    def _show_text(self, text: str) -> onSelReturn:
        cls()
        print(text, flush=True)
        anyKey()
        return onSelReturn()

    def refresh_inventory(self, selItem: c_menu_item) -> onSelReturn:
        self._refresh_inventory()
        if self.inventory is None:
            return onSelReturn().errRet(self.inventory_error)
        return onSelReturn(ok="PHP inventory refreshed.")

    def show_inventory(self, selItem: c_menu_item) -> onSelReturn:
        inventory = self._ensure_inventory()
        if inventory is None:
            return onSelReturn().errRet(self.inventory_error)
        return self._show_text(as_json(inventory))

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
            "Select PHP version",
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
                return onSelReturn().errRet("Cancelled.")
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
            return onSelReturn().errRet(f"PHP plan blocked: {exc}")

    def show_export(self, selItem: c_menu_item) -> onSelReturn:
        try:
            template = load_template(default_template_path())
            version = self._select_version(template)
            if version is None:
                return onSelReturn().errRet("Cancelled.")
            inventory = self._ensure_inventory()
            if inventory is None:
                return onSelReturn().errRet(self.inventory_error)
            export = build_ispconfig_export(inventory, version)
            return self._show_text(render_export_yaml(export))
        except (TemplateValidationError, ISPConfigExportBlocked, ValueError) as exc:
            return onSelReturn().errRet(f"ISPConfig export blocked: {exc}")
