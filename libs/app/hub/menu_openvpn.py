"""Read-only cross-host inventory. The displayed time belongs to the snapshot."""

from __future__ import annotations

from datetime import datetime
from typing import Sequence

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import select, select_item
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import en_color, get_terminal_size, text_color

from .lng.default import *
from .models import HubOpenVpnCertificate, HubOpenVpnClient, HubOpenVpnObservation
from .runtime import hub_runtime

loadLng()


def _time(value: datetime | None) -> str:
    return value.astimezone().strftime("%Y-%m-%d %H:%M") if value else "—"


def _state(value: str) -> str:
    labels = {
        "valid": TXT_HUB_VPN_VALID, "expired": TXT_HUB_VPN_EXPIRED, "revoked": TXT_HUB_VPN_REVOKED,
        "outside-validity": TXT_HUB_VPN_OUTSIDE, "not-ca": TXT_HUB_VPN_NOT_CA,
        "verified": TXT_HUB_VPN_VERIFIED, "stale": TXT_HUB_VPN_STALE, "unlinked": TXT_HUB_VPN_UNLINKED,
        "running": TXT_HUB_VPN_RUNNING, "stopped": TXT_HUB_VPN_STOPPED, "failed": TXT_HUB_VPN_FAILED,
        "absent": TXT_HUB_VPN_ABSENT, "present": TXT_HUB_VPN_PRESENT, "reserved": TXT_HUB_VPN_RESERVED,
        "online": "Online", "offline": "Offline", "no_cert": TXT_HUB_VPN_NO_CERT,
    }
    color = en_color.BRIGHT_YELLOW
    if value in {"valid", "verified", "running", "online", "present"}:
        color = en_color.BRIGHT_GREEN
    elif value in {"failed", "revoked", "not-ca"}:
        color = en_color.BRIGHT_RED
    elif value in {"offline", "absent"}:
        color = en_color.BRIGHT_BLACK
    return text_color(labels.get(value, TXT_HUB_VPN_UNKNOWN), color)


def _online(row: HubOpenVpnClient) -> str:
    if row.online is None:
        return _state("unknown")
    return _state("online" if row.online else "offline")


def _table(
    columns: dict[str, TableField], rows: list[tuple[str, ...]], data: Sequence[object],
) -> list[c_menu_item | select_item]:
    width = max(40, get_terminal_size(fallback=(120, 40)).columns - 10)
    heading, *body = render_table_rows(rows, columns, max_width=width).rows
    items: list[c_menu_item | select_item] = [
        c_menu_item(text_color(heading, en_color.BRIGHT_CYAN), still=True),
    ]
    items.extend(select_item(label, str(i), data=item)
                 for i, (label, item) in enumerate(zip(body, data, strict=True), 1))
    return items


def _page_size(header_rows: int) -> int:
    return min(50, max(1, get_terminal_size(fallback=(120, 40)).lines - header_rows - 12))


def _servers() -> list[c_menu_item | select_item]:
    records = hub_runtime.list_openvpn_inventory()
    if not records:
        return []
    columns = {
        "host": TableField(TXT_HUB_VPN_HOST, max_width=32), "unit": TableField(TXT_HUB_VPN_UNIT, max_width=40),
        "network": TableField(TXT_HUB_VPN_NETWORK), "count": TableField(TXT_HUB_VPN_COUNT),
        "state": TableField(TXT_HUB_STATUS), "at": TableField(TXT_HUB_VPN_OBSERVED),
    }
    return _table(columns, [
        (r.host, r.server.unit, r.server.network or r.server.network_v6 or "—", str(len(r.server.clients)),
         _state(("running" if r.server.running else "stopped") if r.sync_ok else "failed"), _time(r.observed_at))
        for r in records
    ], records)


def _title(record: HubOpenVpnObservation) -> c_menu_block_items:
    s = record.server
    title = c_menu_block_items([text_color(TXT_HUB_VPN_TITLE, en_color.BRIGHT_CYAN)])
    if not record.sync_ok:
        title.append(text_color(TXT_HUB_VPN_ERROR, en_color.BRIGHT_RED))
    title.append((TXT_HUB_VPN_HOST, record.host))
    title.append((TXT_HUB_VPN_UNIT, f"{s.unit} · {_state('running' if s.running else 'stopped')}"))
    networks = " / ".join(n for n in (s.network, s.network_v6) if n) or "—"
    title.append((TXT_HUB_VPN_NETWORK, f"{networks} · {s.protocol}:{s.port} · {s.topology or '—'}"))
    title.append((TXT_HUB_VPN_OBSERVED, _time(record.observed_at)))
    title.append(("Status", f"{_state(s.status_state)} · {_time(s.status_at)}"))
    title.append(("CA", f"{_state(s.ca_state)} · {_time(s.ca_expires_at)}"))
    title.append(("CRL", f"{_state(s.crl_state)} · {_time(s.crl_expires_at)}"))
    return title


def _clients(record: HubOpenVpnObservation) -> list[c_menu_item | select_item]:
    columns = {
        "cn": TableField("CN", max_width=48), "online": TableField("Online"),
        "ips": TableField("VPN IP", max_width=24), "fixed": TableField(TXT_HUB_VPN_FIXED),
        "ccd": TableField("CCD"), "serial": TableField(TXT_HUB_VPN_SERIAL, max_width=14),
        "state": TableField(TXT_HUB_STATUS), "expires": TableField(TXT_HUB_VPN_EXPIRES),
    }
    # Keep every historical serial visible, including a revoked predecessor after renew.
    data = [(c, cert) for c in record.server.clients for cert in c.certificates or (None,)]
    return _table(columns, [
        (c.common_name, _online(c), ", ".join(c.vpn_ips) or "—", c.fixed_ip or "—", _state(c.ccd_state),
         cert.serial if cert else "—", _state(cert.state if cert else "no_cert"),
         _time(cert.expires_at) if cert else "—")
        for c, cert in data
    ], data)


class _Detail(c_menu):
    idleExitSafe = True

    def __init__(
        self, record: HubOpenVpnObservation, client: HubOpenVpnClient | None = None,
        cert: HubOpenVpnCertificate | None = None,
    ) -> None:
        super().__init__()
        self.title = _title(record)
        self.menu = [c_menu_item(TXT_HUB_VPN_READ_ONLY)]
        if client is None:
            self.menu.append(c_menu_item(TXT_HUB_VPN_EMPTY_CN))
            return
        self.title.append(("CN", client.common_name))
        self.title.append(("Online", _online(client)))
        self.title.append(("VPN IP", ", ".join(client.vpn_ips) or "—"))
        self.title.append(("CCD", f"{_state(client.ccd_state)} · {client.fixed_ip or '—'}"))
        if cert:
            self.title.append((TXT_HUB_VPN_SERIAL, cert.serial))
            self.title.append((TXT_HUB_STATUS, _state(cert.state)))
            self.title.append((TXT_HUB_VPN_EXPIRES, _time(cert.expires_at)))
            self.title.append((TXT_HUB_VPN_REVOKED_AT, _time(cert.revoked_at)))
            listed = TXT_HUB_VPN_YES if cert.in_crl else TXT_HUB_VPN_NO
            self.title.append(("CRL · " + TXT_HUB_VPN_SERIAL, listed if cert.in_crl is not None else TXT_HUB_VPN_UNKNOWN))
        else:
            self.menu.append(c_menu_item(TXT_HUB_VPN_NO_CERT))


def show_openvpn_inventory(item: c_menu_item) -> onSelReturn:
    try:
        while True:
            servers = _servers()
            if not servers:
                return onSelReturn(ok=TXT_HUB_VPN_EMPTY)
            selected = select(TXT_HUB_VPN_TITLE, servers, itemsOnPage=_page_size(1), refreshItems=_servers).item
            if selected is None:
                return onSelReturn()
            record: HubOpenVpnObservation = selected.data
            if not record.server.clients:
                _Detail(record).run()
                continue
            while True:
                result = select(None, _clients(record), title=_title(record), itemsOnPage=_page_size(9)).item
                if result is None:
                    break
                _Detail(record, *result.data).run()
    except (OSError, RuntimeError, ValueError):
        return onSelReturn(err=TXT_HUB_VPN_LOAD_ERROR)
