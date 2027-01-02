"""Terminal entry points for the local OpenVPN startup layout and inventory."""

from __future__ import annotations

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import select, select_item
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import en_color, get_terminal_size, text_color

from .client_inventory import CertificateState, Client, current_record
from .client_provision import IssuanceResult, client_metadata
from .client_lifecycle import Result
from .backup_menu import backup_dialog
from .server_menu import ServerCreationMenu, ServerServiceMenu
from .operations_menu import LogrotateMenu, MaintenanceMenu, RouteCatalogueMenu, client_routes_dialog
from .provision_menu import add_client_dialog, client_action_dialog, configuration_fields, mail_dialog, renew_dialog
from .inventory import (
    CAHealth, Instance, Inventory, Issue, Role, check_ca, inspect_inventory, inspect_named_instance,
)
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


_COUNTS = {
    TXT_VPN_SESSIONS: en_color.BRIGHT_GREEN,
    TXT_VPN_CA_VALID: en_color.BRIGHT_GREEN,
    TXT_VPN_CA_EXPIRED: en_color.BRIGHT_YELLOW,
    TXT_VPN_CA_REVOKED: en_color.BRIGHT_RED,
    TXT_VPN_DUPLICATE_IPS: en_color.BRIGHT_RED,
    TXT_VPN_INSTANCES: en_color.BRIGHT_CYAN,
    TXT_VPN_CCD_PROFILES: en_color.BRIGHT_CYAN,
    TXT_VPN_FIXED_IPS: en_color.BRIGHT_CYAN,
    TXT_VPN_IROUTES: en_color.BRIGHT_CYAN,
    TXT_VPN_PUSHES: en_color.BRIGHT_CYAN,
}
_HIGHLIGHTS = {
    "CN", TXT_VPN_ROLE, TXT_VPN_TOPOLOGY, TXT_VPN_VPN_NETWORK, TXT_VPN_VPN_IP, TXT_VPN_DEVICE,
    TXT_VPN_TRANSPORT, TXT_VPN_PORT, TXT_VPN_CLIENT_REMOTE, TXT_VPN_UNIT_FILE, TXT_VPN_CERT_EXPIRY,
}


def _fact(name: str, value: str) -> str:
    """Apply the same visual priorities in the overview and in all reports."""
    if value == TXT_VPN_UNKNOWN:
        return text_color(value, en_color.BRIGHT_YELLOW)
    if value == "—" or (name in _COUNTS and value == "0"):
        return text_color(value, en_color.BRIGHT_BLACK)
    if name in _COUNTS:
        return text_color(value, _COUNTS[name])
    if name in _HIGHLIGHTS:
        return text_color(value, en_color.BRIGHT_CYAN)
    return value


def _header(title: str, rows: list[tuple[str, str]]) -> c_menu_block_items:
    block = c_menu_block_items([text_color(title, en_color.BRIGHT_CYAN, bold=True)])
    for name, value in rows:
        block.append((name, _fact(name, value)))
    return block


def _issue(issue: Issue) -> str:
    severe = issue in {Issue.UNIT_FAILED, Issue.CCD_CONFLICT, Issue.UNSAFE_PATH}
    return text_color(_ISSUES[issue], en_color.BRIGHT_RED if severe else en_color.BRIGHT_YELLOW)


def _state(value: bool | None) -> str:
    if value is None:
        return text_color(TXT_VPN_UNKNOWN, en_color.BRIGHT_YELLOW)
    if value:
        return text_color(TXT_VPN_AVAILABLE, en_color.BRIGHT_GREEN)
    return text_color(TXT_VPN_MISSING, en_color.BRIGHT_YELLOW)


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
        self.title = _header(title, rows)
        self.menu = [c_menu_item(TXT_VPN_READ_ONLY)]



_CERT_STATES: dict[CertificateState, str] = {
    CertificateState.VALID: TXT_VPN_CERT_VALID,
    CertificateState.EXPIRED: TXT_VPN_CERT_EXPIRED,
    CertificateState.REVOKED: TXT_VPN_CERT_REVOKED,
}
_CERT_COLORS: dict[CertificateState, en_color] = {
    CertificateState.VALID: en_color.BRIGHT_GREEN,
    CertificateState.EXPIRED: en_color.BRIGHT_YELLOW,
    CertificateState.REVOKED: en_color.BRIGHT_RED,
}
_CA_HEALTH: dict[CAHealth, str] = {
    CAHealth.VALID: TXT_VPN_CA_OK,
    CAHealth.OUTSIDE_VALIDITY: TXT_VPN_CA_TIME,
    CAHealth.NOT_CA: TXT_VPN_CA_NOT_CA,
    CAHealth.UNVERIFIED: TXT_VPN_UNKNOWN,
}


def _online(value: object) -> str:
    if value is True:
        return TXT_VPN_ONLINE
    if value is False:
        return TXT_VPN_OFFLINE
    return TXT_VPN_UNKNOWN


def _online_color(value: object, text: str) -> str:
    if value is None:
        return text_color(text, en_color.BRIGHT_YELLOW)
    return text_color(text, en_color.BRIGHT_GREEN if value is True else en_color.BRIGHT_BLACK)


def _cert_color(value: object, text: str) -> str:
    return text_color(text, _CERT_COLORS[value]) if isinstance(value, CertificateState) else text


def _certificate_label(records: object) -> str:
    if not isinstance(records, tuple):
        return TXT_VPN_UNKNOWN
    if not records:
        return TXT_VPN_NO_CERTIFICATE
    if (active := current_record(records)) is not None:
        return f"{_CERT_STATES[active.state]} {active.serial}"
    if len(records) != 1:
        return TXT_VPN_CERT_COUNT.format(count=len(records))
    return f"{_CERT_STATES[records[0].state]} {records[0].serial}"


def _address_label(client: Client) -> str:
    if client.online is None:
        return TXT_VPN_UNKNOWN
    return ", ".join(str(ip) for ip in client.addresses) or "—"


def _ccd_label(client: Client, verified: bool) -> str:
    if client.ccd is not None:
        value = str(client.ccd.fixed_ip) if client.ccd.fixed_ip is not None else TXT_VPN_AVAILABLE
        return f"~{value}" if client.ccd.removed else value
    return "—" if verified else TXT_VPN_UNKNOWN


def _client_cert_color(value: object, text: str) -> str:
    if isinstance(value, tuple):
        if (active := current_record(value)) is not None:
            return _cert_color(active.state, text)
        if value and all(record.state is CertificateState.REVOKED for record in value):
            return _cert_color(CertificateState.REVOKED, text)
    # No single status applies to several historical certificates of one CN.
    return text_color(text, en_color.BRIGHT_CYAN if value else en_color.BRIGHT_YELLOW)


def _client_ip_color(value: object, text: str) -> str:
    if text.startswith("~") or text == TXT_VPN_UNKNOWN:
        return text_color(text, en_color.BRIGHT_YELLOW)
    return text_color(text, en_color.BRIGHT_BLACK if text == "—" else en_color.BRIGHT_CYAN)


def _client_page_size(instance: Instance) -> int:
    """Reserve room for the host, heading, notices, actions, footer and prompt."""
    clients = instance.clients
    notices = int(instance.sessions is None or bool(clients and not clients.links_by_cn))
    if clients and any(row.ccd and row.ccd.removed for row in clients.rows):
        notices += 1
    return max(1, min(50, get_terminal_size(fallback=(120, 68)).lines - 18 - notices))


def _client_items(instance: Instance) -> list[c_menu_item | select_item | None]:
    width = get_terminal_size(fallback=(120, 68)).columns
    fields = {
        "cn": TableField("CN", max_width=48),
        "certificate": TableField(TXT_VPN_CERTIFICATE, _certificate_label, _client_cert_color, max_width=16),
        "ip": TableField(TXT_VPN_VPN_IP, on_done=_client_ip_color, max_width=16),
        "ccd": TableField("CCD", on_done=_client_ip_color, max_width=16),
        "online": TableField(TXT_VPN_ONLINE, _online, _online_color, max_width=10),
    }
    overview = instance.clients
    clients = overview.rows if overview is not None else ()
    ccd_verified = overview is not None and overview.ccd_verified
    data = [
        (client.common_name, client.certificates, _address_label(client),
         _ccd_label(client, ccd_verified), client.online)
        for client in clients
    ]
    # Leave space for the menu cursor, the original choice and its separator.
    heading, *rows = render_table_rows(data, fields, max_width=max(40, width - 10)).rows
    items: list[c_menu_item | select_item | None] = [
        c_menu_item(text_color(heading, en_color.BRIGHT_CYAN), still=True),
    ]
    for number, (label, client) in enumerate(zip(rows, clients, strict=True), 1):
        items.append(select_item(label, str(number), client))
    if any(row.ccd and row.ccd.removed for row in clients):
        items.append(c_menu_item(text_color(TXT_VPN_REMOVED_LEGEND, en_color.BRIGHT_YELLOW), still=True))
    if not clients:
        items.append(c_menu_item(TXT_VPN_NO_CLIENTS, still=True))
    if overview is not None and not overview.links_by_cn:
        items.append(c_menu_item(text_color(TXT_VPN_OTHER_IDENTITY, en_color.BRIGHT_YELLOW), still=True))
    elif instance.sessions is None:
        items.append(c_menu_item(text_color(TXT_VPN_STATUS_UNVERIFIED, en_color.BRIGHT_YELLOW), still=True))
    if instance.role is Role.SERVER:
        items.append(select_item(text_color(TXT_VPN_ADD_CLIENT, en_color.BRIGHT_GREEN), "n", still=True))
    return items


def _client_report(client: Client, instance: Instance, ccd_verified: bool) -> _Report:
    fields = [
        ("CN", client.common_name),
        (TXT_VPN_ONLINE, _online_color(client.online, _online(client.online))),
        (TXT_VPN_VPN_IP, _address_label(client)),
        (TXT_VPN_CCD, str(client.ccd.path) if client.ccd is not None else _ccd_label(client, ccd_verified)),
        (TXT_VPN_FIXED_IPS, _ccd_label(client, ccd_verified)),
        (TXT_VPN_SESSIONS, str(len(client.connections)) if client.connections is not None else TXT_VPN_UNKNOWN),
    ]
    if (metadata := client_metadata(instance, client.common_name)) is not None:
        fields.extend(zip((TXT_VPN_CLIENT_NAME, TXT_VPN_BRANCH, TXT_VPN_DESCRIPTION), metadata, strict=True))
    report = _Report(TXT_VPN_CLIENT_DETAIL, fields)
    if not client.certificates:
        report.menu.append(c_menu_item(_client_cert_color(client.certificates, _certificate_label(client.certificates))))
        return report
    columns = {
        "serial": TableField(TXT_VPN_CERT_SERIAL, max_width=48),
        "state": TableField(TXT_VPN_STATE, on_done=_cert_color,
                            format=lambda state: _CERT_STATES[state] if isinstance(state, CertificateState) else ""),
        "expires": TableField(TXT_VPN_CERT_EXPIRY),
    }
    records = [(record.serial, record.state, record.expires.strftime("%Y-%m-%d %H:%M UTC"))
               for record in client.certificates]
    heading, *rows = render_table_rows(records, columns).rows
    report.menu.extend((None, c_menu_item(text_color(heading, en_color.BRIGHT_CYAN))))
    report.menu.extend(c_menu_item(row) for row in rows)
    if client.ccd and client.ccd.removed:
        report.menu.append(c_menu_item(TXT_VPN_REMOVED_LEGEND))
    elif instance.running and instance.clients and instance.clients.links_by_cn:
        report.menu[0] = c_menu_item(text_color(TXT_VPN_GUARDED, en_color.BRIGHT_YELLOW))

        def action(item: c_menu_item) -> onSelReturn:
            if item.choice == "t":
                return client_routes_dialog(instance, client.common_name)
            if item.choice == "m":
                return mail_dialog(instance, client)
            if item.choice == "u":
                outcome = renew_dialog(instance, client)
            elif item.choice in {"r", "d"}:
                outcome = client_action_dialog(instance, client, remove=item.choice == "d")
            else:
                return onSelReturn()
            if isinstance(outcome.data, (Result, IssuanceResult)):
                outcome.endMenu = True
            return outcome

        report.menu.append(None)
        current = current_record(client.certificates)
        if current and client.ccd and client.ccd.fixed_ip:
            report.menu.append(c_menu_item(text_color(TXT_VPN_ROUTES_PICK, en_color.BRIGHT_CYAN), "t", action))
            report.menu.append(c_menu_item(text_color(TXT_VPN_RENEW, en_color.BRIGHT_CYAN), "u", action))
            if current.state is CertificateState.VALID:
                report.menu.append(c_menu_item(text_color(TXT_VPN_MAIL, en_color.BRIGHT_CYAN), "m", action))
        report.menu.extend((
            c_menu_item(text_color(TXT_VPN_REVOKE, en_color.BRIGHT_YELLOW), "r", action),
            c_menu_item(text_color(TXT_VPN_REMOVE, en_color.BRIGHT_RED), "d", action),
        ))
    return report


class _InstanceReport(_Report):
    def __init__(self, instance: Instance, fields: list[tuple[str, str]]) -> None:
        super().__init__(instance.unit, fields)
        self.unit = instance.unit
        if instance.role is Role.SERVER:
            self.menu[0] = c_menu_item(text_color(TXT_VPN_GUARDED, en_color.BRIGHT_YELLOW))
            self.menu.extend((
                c_menu_item(text_color(TXT_VPN_BASIC_CONFIG, en_color.BRIGHT_CYAN), "c", self._configuration),
                c_menu_item(text_color(TXT_VPN_CLIENTS, en_color.BRIGHT_CYAN), "l", self._clients),
                c_menu_item(text_color(TXT_VPN_ADD_CLIENT, en_color.BRIGHT_GREEN), "n", self._add_client),
                c_menu_item(text_color(TXT_VPN_CA_CHECK, en_color.BRIGHT_CYAN), "a", self._ca_check),
                c_menu_item(text_color(TXT_VPN_BACKUPS, en_color.BRIGHT_CYAN), "b", self._backups),
                c_menu_item(text_color(TXT_VPN_SVC_MENU, en_color.BRIGHT_CYAN), "s", self._service),
                c_menu_item(text_color(TXT_VPN_MAINTENANCE, en_color.BRIGHT_CYAN), "m", self._operations, data=MaintenanceMenu),
                c_menu_item(text_color(TXT_VPN_ROUTES_CATALOGUE, en_color.BRIGHT_CYAN), "t", self._operations, data=RouteCatalogueMenu),
                c_menu_item(text_color(TXT_VPN_LOGROTATE, en_color.BRIGHT_CYAN), "g", self._operations, data=LogrotateMenu),
            ))

    def _backups(self, item: c_menu_item) -> onSelReturn:
        return backup_dialog(self.unit)

    def _service(self, item: c_menu_item) -> onSelReturn:
        ServerServiceMenu(self.unit).run()
        return onSelReturn()

    def _operations(self, item: c_menu_item) -> onSelReturn:
        item.data(self.unit).run()
        return onSelReturn()

    def _configuration(self, item: c_menu_item) -> onSelReturn:
        instance = inspect_named_instance(self.unit)
        fields = configuration_fields(instance)
        report = _Report(TXT_VPN_BASIC_CONFIG, fields)
        if (TXT_VPN_CA_PROFILE, TXT_VPN_UNKNOWN) in fields:
            report.menu.append(c_menu_item(text_color(TXT_VPN_PROFILE_NOTE, en_color.BRIGHT_YELLOW)))
        report.run()
        return onSelReturn()

    def _add_client(self, item: c_menu_item) -> onSelReturn:
        return add_client_dialog(self.unit)

    def _clients(self, item: c_menu_item) -> onSelReturn:
        instance = inspect_named_instance(self.unit)

        def refresh() -> list[c_menu_item | select_item | None]:
            nonlocal instance
            instance = inspect_named_instance(self.unit)
            return _client_items(instance)

        title = _header(TXT_VPN_CLIENTS, [(TXT_VPN_UNIT_FILE, self.unit)])
        while True:
            result = select(None, _client_items(instance), title=title, itemsOnPage=_client_page_size(instance),
                            refreshItems=refresh, processingText="")
            if result.item is None:
                return onSelReturn()
            if result.item.choice == "n":
                return self._add_client(result.item)
            if not isinstance(result.item.data, Client):
                return onSelReturn()
            overview = instance.clients
            report = _client_report(result.item.data, instance, overview is not None and overview.ccd_verified)
            report.run()
            if isinstance(report.lastReturn, onSelReturn) and isinstance(report.lastReturn.data, (Result, IssuanceResult)):
                return onSelReturn(ok=report.lastReturn.ok)
            instance = inspect_named_instance(self.unit)

    def _ca_check(self, item: c_menu_item) -> onSelReturn:
        instance = inspect_named_instance(self.unit)
        result = check_ca(instance.ca_certificate)
        counts = instance.certificates
        health_color = {
            CAHealth.VALID: en_color.BRIGHT_GREEN,
            CAHealth.OUTSIDE_VALIDITY: en_color.BRIGHT_RED,
            CAHealth.NOT_CA: en_color.BRIGHT_RED,
            CAHealth.UNVERIFIED: en_color.BRIGHT_YELLOW,
        }[result.health]
        report = _Report(TXT_VPN_CA_CHECK, [
            (TXT_VPN_CA_CERTIFICATE, str(instance.ca_certificate or TXT_VPN_UNKNOWN)),
            (TXT_VPN_STATE, text_color(_CA_HEALTH[result.health], health_color)),
            (TXT_VPN_CERT_EXPIRY, result.expires.strftime("%Y-%m-%d %H:%M UTC") if result.expires else TXT_VPN_UNKNOWN),
            (TXT_VPN_CA_INDEX, str(instance.ca_index or TXT_VPN_UNKNOWN)),
            (TXT_VPN_CA_VALID, str(counts.valid) if counts is not None else TXT_VPN_UNKNOWN),
            (TXT_VPN_CA_EXPIRED, str(counts.expired) if counts is not None else TXT_VPN_UNKNOWN),
            (TXT_VPN_CA_REVOKED, str(counts.revoked) if counts is not None else TXT_VPN_UNKNOWN),
        ])
        report.run()
        return onSelReturn()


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
        fields.extend((TXT_VPN_DIAG, _issue(issue)) for issue in row.issues)
    return _InstanceReport(row, fields)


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
        issues.append((TXT_VPN_STATE, _issue(Issue.SYSTEMD_UNAVAILABLE)))
    if not inventory.layout.binary:
        issues.append((TXT_VPN_BINARY, text_color(TXT_VPN_MISSING, en_color.BRIGHT_RED)))
    bound = {row.config for row in inventory.instances}
    issues.extend((TXT_VPN_CONFIG_UNBOUND, text_color(str(path), en_color.BRIGHT_YELLOW)) for path in inventory.layout.config_files if path not in bound)
    issues.extend((row.unit, _issue(issue)) for row in inventory.instances for issue in row.issues)
    for row in inventory.instances:
        if row.certificates and row.certificates.expired:
            warning = TXT_VPN_EXPIRED_INDEX.format(count=row.certificates.expired)
            issues.append((row.unit, text_color(warning, en_color.BRIGHT_YELLOW)))
    if not issues:
        issues.append((TXT_VPN_STATE, text_color(TXT_VPN_NO_ISSUES, en_color.BRIGHT_GREEN)))
    return _Report(TXT_VPN_DIAG, issues)


class menu(c_menu):
    """OpenVPN inventory and explicitly confirmed client operations."""

    _VERSION_: str = "0.10.1"
    inventory: Inventory

    def onEnterMenu(self) -> None:
        self.inventory = inspect_inventory()

    def onShowMenu(self) -> None:
        self.title = _header(TXT_VPN_MENU, [
            (TXT_VPN_MODE, TXT_VPN_GUARDED),
            (TXT_VPN_INSTANCES, str(len(self.inventory.instances))),
        ])
        self.menu = [
            c_menu_item(row.unit, str(index), _instance_report(row), atRight=_running(row))
            for index, row in enumerate(self.inventory.instances, 1)
        ]
        self.menu.extend((
            None,
            c_menu_item(text_color(TXT_VPN_CREATE_SERVER, en_color.BRIGHT_GREEN), "n", self._create_server),
            c_menu_item(text_color(TXT_VPN_LAYOUT, en_color.BRIGHT_CYAN), "i", _startup_report(self.inventory)),
            c_menu_item(text_color(TXT_VPN_DIAG, en_color.BRIGHT_CYAN), "d", _diagnostics_report(self.inventory)),
            c_menu_item(text_color(TXT_VPN_REFRESH, en_color.BRIGHT_BLUE), "r", self._refresh),
        ))

    def _refresh(self, item: c_menu_item) -> onSelReturn:
        self.inventory = inspect_inventory()
        return onSelReturn()

    def _create_server(self, item: c_menu_item) -> onSelReturn:
        dialog = ServerCreationMenu()
        dialog.run()
        self.inventory = inspect_inventory()
        result = dialog.lastReturn
        return onSelReturn(ok=result.ok, err=result.err) if isinstance(result, onSelReturn) else onSelReturn()
