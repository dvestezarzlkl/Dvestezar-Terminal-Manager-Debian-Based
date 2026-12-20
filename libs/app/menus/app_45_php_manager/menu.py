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
from libs.app.php_manager.discovery import as_json, discover_php
from libs.app.php_manager.ispconfig_export import (
    ISPConfigExportBlocked,
    build_ispconfig_export,
    render_export_yaml,
)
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

    def __init__(self, version: str, sapi: str, binaries: list[dict[str, Any]],
                 services: list[dict[str, Any]], pools: list[dict[str, Any]]):
        super().__init__()
        self.title = f"PHP {version} / {sapi.upper()}"
        self.menu = [
            c_menu_item(row["binary"], atRight=row.get("version") or row.get("status", "unknown"))
            for row in binaries
        ]
        if sapi == "fpm":
            self.menu.extend(
                c_menu_item(row["unit"], f"s{index}", self._service_status, data=row["unit"],
                            atRight=row.get("state", "unknown"))
                for index, row in enumerate(services, 1)
            )
            self.menu.extend(c_menu_item(row["config"]) for row in pools)

    def _service_status(self, item: c_menu_item) -> onSelReturn:
        status = c_service(item.data).status()
        if status is None:
            return onSelReturn(err="FPM service status unavailable.")
        return onSelReturn(ok=f"{item.data}: {status.ActiveState} / {status.SubState}")


class _SeriesMenu(c_menu):
    """Keep same-series binary and service observations individually visible."""

    ESC_is_quit = True

    def __init__(self, version: str, inventory: dict[str, Any]):
        super().__init__()
        self.title = f"PHP {version}"
        state = inventory.get("ispconfig", {}).get("state")
        registration = "ISPConfig absent" if state == "confirmed-absent" else "Registration not verified"
        self.menu = [c_menu_item("ISPConfig", atRight=registration)]
        for sapi, choice in (("cli", "c"), ("cgi", "g"), ("fpm", "f")):
            binaries = [
                row for row in inventory.get("installations", [])
                if row.get("sapi") == sapi and minor_version(row.get("version")) == version
            ]
            services = []
            pools = []
            if sapi == "fpm":
                services = [row for row in inventory.get("services", [])
                            if minor_version(row.get("php_version")) == version]
                pools = [row for row in inventory.get("pools", [])
                         if minor_version(row.get("php_version")) == version]
            if binaries or services or pools:
                details = _SapiMenu(version, sapi, binaries, services, pools)
                self.menu.append(c_menu_item(sapi.upper(), choice, details, atRight="Observed"))
            else:
                self.menu.append(c_menu_item(sapi.upper(), atRight="Not observed"))


class menu(c_menu):
    """Expose the PHP Manager review paths in the regular SysApps menu."""

    _VERSION_: str = "0.1.2"
    ESC_is_quit: bool = True
    minMenuWidth: int = 88

    def onEnterMenu(self) -> None:
        self.inventory: Optional[dict[str, Any]] = None
        self.inventory_error: str = ""
        self._refresh_requested = True

    def _refresh_inventory(self) -> None:
        print_processing_status("Scanning PHP installations, FPM and ISPConfig…")
        try:
            self.inventory = discover_php()
            self.inventory_error = ""
        except Exception as exc:
            # The menu must not leak arbitrary command/configuration output.
            self.inventory = None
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
            c_menu_item(f"PHP {version}", version, _SeriesMenu(version, inventory))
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
