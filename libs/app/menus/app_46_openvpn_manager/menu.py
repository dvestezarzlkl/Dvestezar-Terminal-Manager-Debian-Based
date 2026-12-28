"""Terminal entry points for the local OpenVPN startup layout and inventory."""

from __future__ import annotations

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.term import en_color, text_color

from .inventory import Instance, Inventory, Issue, Role, inspect_inventory
from .lng.default import *


loadLng()

_MENU_NAME_: str = TXT_VPN_MENU

_ISSUES: dict[Issue, str] = {
    Issue.SYSTEMD_UNAVAILABLE: TXT_VPN_SYSTEMD_UNAVAILABLE,
    Issue.UNIT_UNVERIFIED: TXT_VPN_UNIT_UNVERIFIED,
    Issue.UNIT_FAILED: TXT_VPN_UNIT_FAILED,
    Issue.START_UNVERIFIED: TXT_VPN_START_UNVERIFIED,
    Issue.UNSAFE_PATH: TXT_VPN_UNSAFE_PATH,
    Issue.CONFIG_UNREADABLE: TXT_VPN_CONFIG_UNREADABLE,
    Issue.CONFIG_UNSUPPORTED: TXT_VPN_CONFIG_UNSUPPORTED,
    Issue.TOPOLOGY_UNVERIFIED: TXT_VPN_TOPOLOGY_UNVERIFIED,
    Issue.CCD_UNVERIFIED: TXT_VPN_CCD_UNVERIFIED,
    Issue.CCD_CONFLICT: TXT_VPN_CCD_CONFLICT,
    Issue.CA_UNVERIFIED: TXT_VPN_CA_UNVERIFIED,
    Issue.STATUS_UNVERIFIED: TXT_VPN_STATUS_UNVERIFIED,
    Issue.LOG_UNAVAILABLE: TXT_VPN_LOG_UNAVAILABLE,
}
_ROLES: dict[Role, str] = {
    Role.SERVER: TXT_VPN_SERVER,
    Role.CLIENT: TXT_VPN_CLIENT,
    Role.UNKNOWN: TXT_VPN_UNKNOWN,
}


def _state(value: bool | None) -> str:
    if value is None:
        return TXT_VPN_UNKNOWN
    return TXT_VPN_AVAILABLE if value else TXT_VPN_MISSING


def _running(row: Instance) -> str:
    if row.running is None:
        return text_color(TXT_VPN_UNKNOWN, en_color.BRIGHT_BLACK)
    if row.running:
        return text_color(TXT_VPN_RUNNING, en_color.BRIGHT_GREEN)
    return text_color(TXT_VPN_NOT_RUNNING, en_color.BRIGHT_YELLOW)


class _Report(c_menu):
    """Display related read-only facts with the standard menu header and Escape."""

    def __init__(self, title: str, rows: list[tuple[str, str]]) -> None:
        super().__init__()
        self.title = c_menu_block_items([title, *rows])
        self.menu = [c_menu_item(TXT_VPN_READ_ONLY)]


def _instance_report(row: Instance) -> _Report:
    fields = [
        (TXT_VPN_ROLE, _ROLES[row.role]),
        (TXT_VPN_STATE, _running(row)),
        (TXT_VPN_CONFIG, str(row.config or TXT_VPN_UNKNOWN)),
        (TXT_VPN_CWD, str(row.working_directory or TXT_VPN_UNKNOWN)),
        (TXT_VPN_TOPOLOGY, row.topology or TXT_VPN_UNKNOWN),
        (TXT_VPN_CCD, str(row.ccd_directory or TXT_VPN_UNKNOWN)),
        (TXT_VPN_CA_INDEX, str(row.ca_index or TXT_VPN_UNKNOWN)),
        (TXT_VPN_STATUS_FILE, str(row.status_file or TXT_VPN_UNKNOWN)),
        (TXT_VPN_LOG_FILE, str(row.log_file or TXT_VPN_UNKNOWN)),
        (TXT_VPN_SESSIONS, str(row.sessions) if row.sessions is not None else TXT_VPN_UNKNOWN),
    ]
    if row.ccd is not None:
        fields.extend((
            (TXT_VPN_CCD_PROFILES, str(row.ccd.profiles)),
            (TXT_VPN_FIXED_IPS, str(row.ccd.fixed_ips)),
            (TXT_VPN_DUPLICATE_IPS, str(row.ccd.duplicate_ips)),
            (TXT_VPN_IROUTES, str(row.ccd.iroutes)),
            (TXT_VPN_PUSHES, str(row.ccd.pushes)),
        ))
    if row.certificates is not None:
        fields.extend((
            (TXT_VPN_CA_VALID, str(row.certificates.valid)),
            (TXT_VPN_CA_EXPIRED, str(row.certificates.expired)),
            (TXT_VPN_CA_REVOKED, str(row.certificates.revoked)),
        ))
    if row.issues:
        fields.extend((TXT_VPN_DIAG, _ISSUES[issue]) for issue in row.issues)
    return _Report(row.unit, fields)


def _startup_report(inventory: Inventory) -> _Report:
    layout = inventory.layout
    fields = [(TXT_VPN_BINARY, _state(layout.binary)), (TXT_VPN_LEGACY_INIT, _state(layout.legacy_init))]
    fields.extend((str(path), _state(exists)) for path, exists in layout.directories)
    fields.extend((TXT_VPN_UNIT_FILE, unit) for unit in layout.unit_files)
    fields.extend((TXT_VPN_CONFIG, str(path)) for path in layout.config_files)
    fields.extend((TXT_VPN_CA_PROFILE, str(path)) for path in layout.ca_profiles)
    return _Report(TXT_VPN_LAYOUT, fields)


def _diagnostics_report(inventory: Inventory) -> _Report:
    issues: list[tuple[str, str]] = []
    if not inventory.layout.systemd_available:
        issues.append((TXT_VPN_STATE, _ISSUES[Issue.SYSTEMD_UNAVAILABLE]))
    if not inventory.layout.binary:
        issues.append((TXT_VPN_BINARY, TXT_VPN_MISSING))
    bound = {row.config for row in inventory.instances}
    issues.extend((TXT_VPN_CONFIG_UNBOUND, str(path)) for path in inventory.layout.config_files if path not in bound)
    issues.extend((row.unit, _ISSUES[issue]) for row in inventory.instances for issue in row.issues)
    if not issues:
        issues.append((TXT_VPN_STATE, TXT_VPN_NO_ISSUES))
    return _Report(TXT_VPN_DIAG, issues)


class menu(c_menu):
    """Read-only OpenVPN instances exposed through the normal SysApps discovery."""

    _VERSION_: str = "0.1.0"
    inventory: Inventory

    def onEnterMenu(self) -> None:
        self.inventory = inspect_inventory()

    def onShowMenu(self) -> None:
        self.title = c_menu_block_items([
            TXT_VPN_MENU,
            (TXT_VPN_MODE, TXT_VPN_READ_ONLY),
            (TXT_VPN_INSTANCES, str(len(self.inventory.instances))),
        ])
        self.menu = [
            c_menu_item(row.unit, str(index), _instance_report(row), atRight=_running(row))
            for index, row in enumerate(self.inventory.instances, 1)
        ]
        self.menu.extend((
            None,
            c_menu_item(TXT_VPN_LAYOUT, "i", _startup_report(self.inventory)),
            c_menu_item(TXT_VPN_DIAG, "d", _diagnostics_report(self.inventory)),
            c_menu_item(TXT_VPN_REFRESH, "r", self._refresh),
        ))

    def _refresh(self, item: c_menu_item) -> onSelReturn:
        self.inventory = inspect_inventory()
        return onSelReturn()