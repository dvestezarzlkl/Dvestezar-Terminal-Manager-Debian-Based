"""Standard c_menu entry points for creating and controlling an OpenVPN server."""

from __future__ import annotations

from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
import socket

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import confirm, get_input, select, select_item
from libs.JBLibs.managed_fs import ManagedFsError
from libs.JBLibs.systemdService import ServiceAction, c_service, run_service_action
from libs.JBLibs.term import en_color, text_color
from libs.app import cfg
from libs.app.menu_service_controls import service_items, view_live_service_log, view_service_status
from libs.app.runtime_lock import runtime_operation

from .issuance_files import PendingIssuanceError
from .inventory import Roots
from .maintenance_service import ensure_maintenance_timer
from .server_setup import (
    CA_YEARS, ServerDraft, ServerSetupError, check_server_environment, create_server,
    review_server, validate_draft,
)
from .lng.default import *


loadLng()


class ServerCreationMenu(c_menu):
    """Keep the new server draft together with the CA and client defaults."""

    def __init__(self) -> None:
        super().__init__()
        self.draft = ServerDraft("sysapps-vpn", IPv4Network("10.253.0.0/24"),
                                 str(cfg.SERVER_URL or socket.getfqdn()))
        self.original = self.draft
        self.created = False

    @property
    def idleExitSafe(self) -> bool:
        return self.created or self.draft == self.original

    def onShowMenu(self) -> None:
        draft = self.draft
        self.title = c_menu_block_items([
            text_color(TXT_VPN_CREATE_SERVER, en_color.BRIGHT_CYAN),
            (TXT_VPN_SERVER_NAME, draft.name),
            (TXT_VPN_VPN_NETWORK, str(draft.network)),
            (TXT_VPN_CLIENT_REMOTE, draft.remote),
            (TXT_VPN_LISTEN, str(draft.bind_address)),
            (TXT_VPN_PORT, f"{draft.port}/UDP"),
            (TXT_VPN_CA_LIFETIME, TXT_VPN_VALID_YEARS.format(years=draft.ca_years)),
            (TXT_VPN_MAINTENANCE, TXT_VPN_MAINT_ON if draft.automatic_renewal else TXT_VPN_MAINT_OFF),
            (TXT_VPN_CA_CERTIFICATE, str(Roots().config / "keys" / draft.name / "ca.crt")),
            (TXT_VPN_ZIP_EXPORT, TXT_VPN_ZIP_OFF),
        ])
        self.menu = [
            c_menu_item(TXT_VPN_SERVER_NAME, "n", self._edit, data="name"),
            c_menu_item(TXT_VPN_VPN_NETWORK, "v", self._edit, data="network"),
            c_menu_item(TXT_VPN_CLIENT_REMOTE, "h", self._edit, data="remote"),
            c_menu_item(TXT_VPN_LISTEN, "i", self._edit, data="bind_address"),
            c_menu_item(TXT_VPN_PORT, "p", self._edit, data="port"),
            c_menu_item(TXT_VPN_CA_LIFETIME, "y", self._years),
            c_menu_item(TXT_VPN_MAINTENANCE, "o", self._automatic),
            None,
            c_menu_item(TXT_VPN_CREATE_NOTE),
            c_menu_item(text_color(TXT_VPN_CREATE_SERVER, en_color.BRIGHT_GREEN), "a", self._create),
        ]

    def _edit(self, item: c_menu_item) -> onSelReturn:
        field = str(item.data)
        parsers = {"name": str, "network": IPv4Network, "remote": str,
                   "bind_address": IPv4Address, "port": int}
        current = str(getattr(self.draft, field))

        def accepted(value: str) -> bool:
            try:
                validate_draft(replace(self.draft, **{field: parsers[field](value)}))
                return True
            except (TypeError, ValueError):
                return False

        entered = get_input(str(item.label), accept_empty=True, rgx=accepted, maxLen=253,
                            clearScreen=True, titleNote=TXT_VPN_KEEP_VALUE.format(value=current),
                            errTx=TXT_VPN_SERVER_INVALID)
        if entered:
            self.draft = replace(self.draft, **{field: parsers[field](entered)})
        return onSelReturn()

    def _years(self, item: c_menu_item) -> onSelReturn:
        options = [select_item(
            text_color(TXT_VPN_VALID_YEARS.format(years=years), en_color.BRIGHT_GREEN)
            if years == 10 else TXT_VPN_VALID_YEARS.format(years=years), str(years), years)
            for years in (10, *[value for value in CA_YEARS if value != 10])]
        choice = select(None, options, title=TXT_VPN_CA_LIFETIME)
        if choice.item is not None:
            self.draft = replace(self.draft, ca_years=choice.item.data)
        return onSelReturn()

    def _automatic(self, item: c_menu_item) -> onSelReturn:
        self.draft = replace(self.draft, automatic_renewal=not self.draft.automatic_renewal)
        return onSelReturn()

    def _create(self, item: c_menu_item) -> onSelReturn:
        try:
            plan = review_server(self.draft)
            check_server_environment(plan)
            draft = plan.draft
            heading = "\n".join((
                TXT_VPN_CREATE_SERVER, draft.unit, str(plan.config),
                f"{draft.network} · {draft.bind_address}:{draft.port}/UDP",
                f"{TXT_VPN_CLIENT_REMOTE}  {draft.remote}",
                f"CA  {draft.name} CA · {plan.ca_expires:%Y-%m-%d %H:%M UTC}",
                TXT_VPN_CREATE_NOTE, TXT_VPN_CA_BINDING,
                TXT_VPN_MAINT_APPROVAL if draft.automatic_renewal else TXT_VPN_MAINT_OFF,
            ))
            if not confirm(heading, make_cls=True):
                return onSelReturn()
            with runtime_operation("openvpn-create-server"):
                if draft.automatic_renewal:
                    ensure_maintenance_timer()
                create_server(plan)
            self.created = True
            return onSelReturn(ok=TXT_VPN_SERVER_CREATED.format(unit=draft.unit), endMenu=True, data=draft)
        except (ValueError, RuntimeError, OSError) as error:
            return onSelReturn(err=TXT_VPN_CREATE_ERROR.format(reason=str(error)))


class ServerServiceMenu(c_menu):
    """Use the same service controls as Node-RED and PHP."""

    def __init__(self, unit: str) -> None:
        super().__init__()
        name, separator, instance = unit.removesuffix(".service").partition("@")
        self.service = c_service(name, instance if separator else None)

    def onShowMenu(self) -> None:
        status = self.service.status()
        if status is None:
            self.menu = [c_menu_item(TXT_VPN_UNKNOWN)]
            return
        actions = {
            ServiceAction.START: (TXT_VPN_SVC_START, "s", self._action),
            ServiceAction.STOP: (TXT_VPN_SVC_STOP, "t", self._action),
            ServiceAction.RESTART: (TXT_VPN_SVC_RESTART, "r", self._action),
            ServiceAction.ENABLE: (TXT_VPN_SVC_ENABLE, "e", self._action),
            ServiceAction.DISABLE: (TXT_VPN_SVC_DISABLE, "e", self._action),
        }
        running = self.service.running(status)
        self.title = c_menu_block_items([
            text_color(self.service.fullName, en_color.BRIGHT_CYAN),
            (TXT_VPN_STATE, text_color(TXT_VPN_RUNNING if running else TXT_VPN_NOT_RUNNING,
                                      en_color.BRIGHT_GREEN if running else en_color.BRIGHT_YELLOW)),
            (TXT_VPN_SVC_BOOT, TXT_VPN_AVAILABLE if self.service.enabled(status) else TXT_VPN_MISSING),
        ])
        self.menu = service_items(self.service, status, actions)
        self.menu.extend((
            None,
            c_menu_item(TXT_VPN_SVC_STATUS, "i", lambda item: view_service_status(self.service, error=TXT_VPN_SVC_ERROR)),
            c_menu_item(TXT_VPN_SVC_LOG, "l", lambda item: view_live_service_log(
                self.service, exit_hint=TXT_VPN_SVC_LOG_EXIT, error=TXT_VPN_SVC_ERROR)),
        ))

    def _action(self, item: c_menu_item) -> onSelReturn:
        if not confirm(f"{item.label}\n{self.service.fullName}", make_cls=True):
            return onSelReturn()
        with runtime_operation("openvpn-service"):
            ok = run_service_action(self.service, item.data)
        return onSelReturn(ok=TXT_VPN_SVC_OK) if ok else onSelReturn(err=TXT_VPN_SVC_ERROR)
