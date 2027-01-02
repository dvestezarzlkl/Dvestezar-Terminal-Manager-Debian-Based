"""Shared c_menu flows for approved PKI maintenance, CCD catalogues and log rotation."""

from __future__ import annotations

from ipaddress import IPv4Network
from pathlib import Path
from typing import Callable

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm, get_input, select, select_check, select_item
from libs.JBLibs.logrotate import LogrotatePlan, LogrotatePolicy, apply_logrotate, dry_run_logrotate, review_logrotate
from libs.JBLibs.systemdService import c_timer
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import en_color, text_color
from libs.app import cfg
from libs.app.runtime_lock import runtime_operation

from .client_provision import Target, load_target
from .inventory import Instance, inspect_named_instance
from .issuance_files import issuance_lock
from .maintenance import configure_maintenance, maintain_instance, maintenance_status
from .maintenance_service import UNIT, ensure_maintenance_timer
from .routes import (
    CCDRoute, RouteCatalogue, RouteKind, apply_ccd_routes, load_catalogue, save_catalogue, selected_routes, validate_routes,
)
from .lng.default import *


loadLng()


def _route_label(row: CCDRoute) -> str:
    kind = TXT_VPN_ROUTE_PUSH if row.kind is RouteKind.PUSH else TXT_VPN_ROUTE_BEHIND
    return f"{row.name} · {row.network} · {kind}"


def pick_routes(target: Target, current: tuple[CCDRoute, ...] = ()) -> tuple[CCDRoute, ...] | None:
    """Use the common checkbox selector; Esc keeps the current draft/client unchanged."""
    entries = load_catalogue(target).entries
    if not entries:
        return ()
    choices = [select_item(_route_label(row), str(index), row.name) for index, row in enumerate(entries, 1)]
    result = select_check(TXT_VPN_ROUTES_HINT, choices, tuple(row.name for row in current),
                          title=TXT_VPN_ROUTES_PICK, save_label=TXT_VPN_ROUTES_ACCEPT, clear_label=TXT_VPN_ROUTES_CLEAR)
    if result is None or not result.saved:
        return None
    return tuple(row for row in entries if row.name in result.selected)


class _OperationMenu(c_menu):
    def __init__(self, unit: str) -> None:
        super().__init__()
        self.unit = unit

    def _target(self) -> Target:
        return load_target(inspect_named_instance(self.unit), configured_host=str(cfg.SERVER_URL or ""),
                           require_fresh_status=False)

    def _execute(self, action: Callable[[], onSelReturn]) -> onSelReturn:
        try:
            return action()
        except (ValueError, RuntimeError, OSError) as error:
            return onSelReturn(err=TXT_VPN_OPERATION_FAILED.format(reason=str(error)))


class MaintenanceMenu(_OperationMenu):
    def onShowMenu(self) -> None:
        self.title = c_menu_block_items([text_color(TXT_VPN_MAINTENANCE, en_color.BRIGHT_CYAN), self.unit])
        try:
            status = maintenance_status(self._target())
        except (ValueError, RuntimeError, OSError) as error:
            self.menu = [c_menu_item(TXT_VPN_OPERATION_FAILED.format(reason=str(error)))]
            return
        enabled = status.policy.enabled
        timer = c_timer(UNIT, checkService=False)
        for label, value in ((TXT_VPN_CA_CERTIFICATE, status.ca_expires),
                             (TXT_VPN_SERVER_EXPIRY, status.server_expires), (TXT_VPN_CRL_EXPIRY, status.crl_expires)):
            self.title.append((label, value.strftime("%Y-%m-%d %H:%M UTC")))
        self.title.append((TXT_VPN_MAINTENANCE, text_color(TXT_VPN_MAINT_ON if enabled else TXT_VPN_MAINT_OFF,
                                                        en_color.BRIGHT_GREEN if enabled else en_color.BRIGHT_YELLOW)))
        self.title.append((TXT_VPN_MAINT_TIMER, TXT_VPN_RUNNING if timer.running() else TXT_VPN_NOT_RUNNING))
        self.menu = [
            c_menu_item(TXT_VPN_MAINT_SCHEDULE), c_menu_item(TXT_VPN_MAINT_RESTART), None,
            c_menu_item(TXT_VPN_MAINT_DISABLE if enabled else TXT_VPN_MAINT_ENABLE, "e", self._toggle, data=not enabled),
            c_menu_item(text_color(TXT_VPN_MAINT_NOW, en_color.BRIGHT_YELLOW), "r", self._renew, enabled=enabled),
        ]

    def _toggle(self, item: c_menu_item) -> onSelReturn:
        def action() -> onSelReturn:
            target = self._target()
            enabled = bool(item.data)
            note = TXT_VPN_MAINT_APPROVAL if enabled else TXT_VPN_MAINT_DISABLE
            if not confirm(self.unit + "\n" + note, make_cls=True):
                return onSelReturn()
            with runtime_operation("openvpn-renewal-policy"):
                if enabled:
                    ensure_maintenance_timer()
                configure_maintenance(target, enabled)
            return onSelReturn(ok=TXT_VPN_MAINT_SAVED)
        return self._execute(action)

    def _renew(self, item: c_menu_item) -> onSelReturn:
        def action() -> onSelReturn:
            target = self._target()
            if not confirm(self.unit + "\n" + TXT_VPN_MAINT_FORCE, make_cls=True):
                return onSelReturn()
            with runtime_operation("openvpn-renew-server"):
                result = maintain_instance(target.instance, force=True)
            return onSelReturn(ok=TXT_VPN_MAINT_DONE.format(crl=result.crl_renewed, server=result.server_renewed), data=result)
        return self._execute(action)


class RouteCatalogueMenu(_OperationMenu):
    target: Target
    catalogue: RouteCatalogue

    def onShowMenu(self) -> None:
        self.title = c_menu_block_items([text_color(TXT_VPN_ROUTES_CATALOGUE, en_color.BRIGHT_CYAN), self.unit])
        try:
            self.target = self._target()
            self.catalogue = load_catalogue(self.target)
            fields = {"name": TableField(TXT_VPN_ROUTE_NAME, max_width=28),
                      "network": TableField(TXT_VPN_VPN_NETWORK, max_width=18),
                      "kind": TableField(TXT_VPN_ROUTE_KIND, max_width=28)}
            data = [(row.name, str(row.network), TXT_VPN_ROUTE_PUSH if row.kind is RouteKind.PUSH else TXT_VPN_ROUTE_BEHIND)
                    for row in self.catalogue.entries]
            heading, *rows = render_table_rows(data, fields).rows
            self.menu = [c_menu_item(text_color(heading, en_color.BRIGHT_CYAN))]
            self.menu.extend(c_menu_item(line, str(index), self._entry, data=entry)
                             for index, (line, entry) in enumerate(zip(rows, self.catalogue.entries, strict=True), 1))
            self.menu.extend((None, c_menu_item(TXT_VPN_ROUTES_HINT),
                              c_menu_item(text_color(TXT_VPN_ROUTE_ADD, en_color.BRIGHT_GREEN), "n", self._edit)))
        except (ValueError, RuntimeError, OSError) as error:
            self.menu = [c_menu_item(TXT_VPN_OPERATION_FAILED.format(reason=str(error)))]

    def _entry(self, item: c_menu_item) -> onSelReturn:
        choice = select(None, [select_item(TXT_VPN_ROUTE_EDIT, "e"), select_item(TXT_VPN_ROUTE_DELETE, "d")],
                        title=_route_label(item.data))
        if choice.item is None:
            return onSelReturn()
        if choice.item.choice == "e":
            return self._edit(item)

        def action() -> onSelReturn:
            if confirm(TXT_VPN_ROUTE_DELETE + "\n" + _route_label(item.data), make_cls=True):
                save_catalogue(self.target, self.catalogue, tuple(row for row in self.catalogue.entries if row != item.data))
            return onSelReturn()
        return self._execute(action)

    def _edit(self, item: c_menu_item) -> onSelReturn:
        def action() -> onSelReturn:
            old = item.data if isinstance(item.data, CCDRoute) else None
            name = get_input(TXT_VPN_ROUTE_NAME, accept_empty=old is not None, maxLen=63,
                             rgx=lambda value: value.isascii() and all(c.isalnum() or c in "_.-" for c in value),
                             titleNote=old.name if old else self.unit, clearScreen=True)
            if name is None:
                return onSelReturn()
            name = name or old.name

            def valid_network(value: str) -> bool:
                try:
                    IPv4Network(value)
                    return True
                except ValueError:
                    return False

            value = get_input(TXT_VPN_VPN_NETWORK, accept_empty=old is not None, maxLen=18, rgx=valid_network,
                              titleNote=str(old.network) if old else name, clearScreen=True)
            if value is None:
                return onSelReturn()
            network = IPv4Network(value) if value else old.network
            choice = select(None, [select_item(TXT_VPN_ROUTE_PUSH, "p", RouteKind.PUSH),
                                   select_item(TXT_VPN_ROUTE_BEHIND, "i", RouteKind.BEHIND_CLIENT)], title=TXT_VPN_ROUTE_KIND)
            if choice.item is None:
                return onSelReturn()
            row = CCDRoute(name, network, choice.item.data)
            if confirm(_route_label(row) + "\n" + TXT_VPN_ROUTES_HINT, make_cls=True):
                entries = tuple(entry for entry in self.catalogue.entries if entry != old) + (row,)
                save_catalogue(self.target, self.catalogue, entries)
            return onSelReturn()
        return self._execute(action)


def client_routes_dialog(instance: Instance, common_name: str) -> onSelReturn:
    try:
        target = load_target(inspect_named_instance(instance.unit), require_fresh_status=False)
        entries = pick_routes(target, selected_routes(target, common_name))
        if entries is None:
            return onSelReturn()
        validate_routes(target, entries, common_name=common_name)
        preview = "\n".join((instance.unit + " · " + common_name, *(_route_label(row) for row in entries), TXT_VPN_ROUTES_RECONNECT))
        if confirm(preview, make_cls=True):
            with runtime_operation("openvpn-ccd-routes"):
                apply_ccd_routes(target, common_name, entries)
            return onSelReturn(ok=TXT_VPN_ROUTES_SAVED)
        return onSelReturn()
    except (ValueError, RuntimeError, OSError) as error:
        return onSelReturn(err=TXT_VPN_OPERATION_FAILED.format(reason=str(error)))


class LogrotateMenu(_OperationMenu):
    plan: LogrotatePlan

    def _plan(self) -> LogrotatePlan:
        target = self._target()
        instance = target.instance
        if instance.log_file is None or instance.status_file is None or instance.log_file == instance.status_file:
            raise ValueError(TXT_VPN_LOGROTATE_UNVERIFIED)
        path = Path("/etc/logrotate.d") / ("sysapps-" + self.unit.removesuffix(".service"))
        protected = (instance.status_file, instance.config, target.ca.profile, target.ca.certificate,
                     target.ca.private_key, target.ca.index, target.ca.serial_file, target.ca.crl_number,
                     target.server.server_certificate, target.server.server_key, target.server.crl,
                     target.server.tls_key, target.server.dh_parameters)
        return review_logrotate(path, LogrotatePolicy((instance.log_file,)),
                                forbidden=tuple(value for value in protected if value is not None))

    def onShowMenu(self) -> None:
        self.title = c_menu_block_items([text_color(TXT_VPN_LOGROTATE, en_color.BRIGHT_CYAN), self.unit])
        try:
            self.plan = self._plan()
            self.title.append((TXT_VPN_LOG_FILE, str(self.plan.policy.paths[0])))
            self.title.append((TXT_VPN_LOGROTATE_CONFIG, str(self.plan.before.path)))
            self.title.append((TXT_VPN_LOGROTATE_CAPACITY, f"{self.plan.free_bytes} / {self.plan.required_bytes} B"))
            self.menu = [c_menu_item(TXT_VPN_LOGROTATE_POLICY), c_menu_item(TXT_VPN_LOGROTATE_COPY),
                         *(c_menu_item(TXT_VPN_LOGROTATE_CONFLICT + " " + str(path)) for path in self.plan.conflicts), None,
                         c_menu_item(text_color(TXT_VPN_LOGROTATE_DRY, en_color.BRIGHT_CYAN), "p", self._preview),
                         c_menu_item(text_color(TXT_VPN_LOGROTATE_APPLY, en_color.BRIGHT_YELLOW), "a", self._apply)]
        except (ValueError, RuntimeError, OSError) as error:
            self.menu = [c_menu_item(TXT_VPN_OPERATION_FAILED.format(reason=str(error)))]

    def _preview(self, item: c_menu_item) -> onSelReturn:
        def action() -> onSelReturn:
            output = dry_run_logrotate(self.plan)
            report = c_menu()
            report.title = c_menu_block_items([TXT_VPN_LOGROTATE_DRY, self.unit])
            report.menu = [c_menu_item(line) for line in (self.plan.content.decode() + "\n" + output).splitlines()]
            report.run()
            return onSelReturn()
        return self._execute(action)

    def _apply(self, item: c_menu_item) -> onSelReturn:
        def action() -> onSelReturn:
            dry_run_logrotate(self.plan)
            if not confirm(self.unit + "\n" + self.plan.content.decode() + TXT_VPN_LOGROTATE_COPY, make_cls=True):
                return onSelReturn()
            fresh = self._plan()
            if fresh.policy != self.plan.policy or fresh.forbidden != self.plan.forbidden:
                raise ValueError(TXT_VPN_LOGROTATE_UNVERIFIED)
            with runtime_operation("openvpn-logrotate"), issuance_lock(self._target().ca):
                apply_logrotate(self.plan)
            return onSelReturn(ok=TXT_VPN_LOGROTATE_SAVED)
        return self._execute(action)
