from __future__ import annotations

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, c_menu_title_label
from libs.JBLibs.input import anyKey, get_input, reset
from libs.JBLibs.term import TerminalKey, cls, en_color, text_color

from .runtime import hub_runtime


_HOST_WIDTH = 22
_USER_WIDTH = 18
_AUTH_WIDTH = 28
_PAGE_SIZE = 25


def _fit(value: str, width: int) -> str:
    value = str(value or "")
    if len(value) <= width:
        return value
    if width <= 3:
        return value[:width]
    return value[: width - 3] + "..."


def _yn_short(value: str) -> str:
    return {"yes": "Y", "no": "N"}.get(str(value or "").lower(), "?")


def _root_short(value: str) -> str:
    value = str(value or "").lower()
    return {
        "without-password": "key",
        "prohibit-password": "key",
        "forced-commands-only": "cmd",
        "yes": "yes",
        "no": "no",
    }.get(value, value or "?")


def _auth(account) -> str:
    text = (
        f"K:{_yn_short(account.pubkey_auth)} "
        f"P:{_yn_short(account.password_auth)} "
        f"I:{_yn_short(account.kbd_interactive_auth)} "
        f"M:{account.authentication_methods or '?'}"
    )
    if account.permit_root_login:
        text += f" R:{_root_short(account.permit_root_login)}"
    return text


def _host(row) -> str:
    return row.service_host or row.fqdn or row.hostname or row.machine_id


class HubSshSecurityInventoryMenu(c_menu):
    """Read-only cross-host SSH administrator security inventory."""

    idleExitSafe = True

    choiceBack = None
    ESC_is_quit = True
    minMenuWidth = 100

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.page = 0
        self.pageItemsCount = _PAGE_SIZE
        self.filterText = ""
        self.keyBind(TerminalKey.PAGE_UP.value, self.pageUp)
        self.keyBind(TerminalKey.PAGE_DOWN.value, self.pageDown)
        self.keyBind(TerminalKey.HOME.value, self.toTop)
        self.keyBind(TerminalKey.END.value, self.toBottom)
        self.keyBind(TerminalKey.F3.value, self.setFilter)

    def _load(self):
        rows = list(hub_runtime.list_ssh_security_accounts())
        needle = self.filterText.casefold().strip()
        if not needle:
            return rows
        filtered = []
        for row in rows:
            account = row.account
            haystack = " ".join((
                _host(row),
                row.hostname,
                row.fqdn,
                row.service_host,
                account.username,
                account.role,
                account.password_state,
                account.totp_state,
                _auth(account),
                account.risk,
                account.risk_reason,
            )).casefold()
            if needle in haystack:
                filtered.append(row)
        return filtered

    def _max_page(self, count: int) -> int:
        return 0 if count <= 0 else (count - 1) // self.pageItemsCount

    def _set_page(self, page: int, count: int) -> None:
        self.page = max(0, min(page, self._max_page(count)))
        self._selectedItem = None
        self.menuRecycle = True

    @staticmethod
    def _risk_color(risk: str) -> en_color:
        return {
            "CRIT": en_color.BRIGHT_RED,
            "WARN": en_color.BRIGHT_YELLOW,
            "OK": en_color.GREEN,
            "OK+": en_color.CYAN,
            "UNK": en_color.BRIGHT_BLACK,
        }.get(risk, en_color.BRIGHT_BLACK)

    @staticmethod
    def _header() -> str:
        return (
            f"{'Host':<{_HOST_WIDTH}} | "
            f"{'User':<{_USER_WIDTH}} | "
            f"{'Role':<5} | "
            f"{'Keys':>4} | "
            f"{'Pwd':<5} | "
            f"{'TOTP':<6} | "
            f"{'AUTH':<{_AUTH_WIDTH}} | "
            f"{'Risk':<4}"
        )

    @staticmethod
    def _row(row) -> str:
        account = row.account
        return (
            f"{_fit(_host(row), _HOST_WIDTH):<{_HOST_WIDTH}} | "
            f"{_fit(account.username, _USER_WIDTH):<{_USER_WIDTH}} | "
            f"{account.role:<5} | "
            f"{account.authorized_keys:>4} | "
            f"{account.password_state:<5} | "
            f"{account.totp_state:<6} | "
            f"{_fit(_auth(account), _AUTH_WIDTH):<{_AUTH_WIDTH}} | "
            f"{account.risk:<4}"
        )

    def onShowMenu(self) -> None:
        error = ""
        try:
            rows = self._load()
        except Exception as exc:
            rows = []
            error = str(exc)

        counts = {
            risk: sum(1 for row in rows if row.account.risk == risk)
            for risk in ("CRIT", "WARN", "UNK", "OK", "OK+")
        }
        max_page = self._max_page(len(rows))
        if self.page > max_page:
            self.page = max_page

        self.title = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        self.title.append(TXT_HUB_SSH_SECURITY_TITLE)
        self.subTitle = c_menu_block_items()
        self.subTitle.append((TXT_HUB_SSH_SECURITY_ITEMS, str(len(rows))))
        self.subTitle.append((
            TXT_HUB_SSH_SECURITY_RISK,
            f"CRIT={counts['CRIT']} WARN={counts['WARN']} UNK={counts['UNK']} OK={counts['OK']} OK+={counts['OK+']}",
        ))
        self.subTitle.append((
            TXT_HUB_SSH_SECURITY_FILTER,
            self.filterText or TXT_HUB_SSH_SECURITY_FILTER_NONE,
        ))
        if error:
            self.subTitle.append((
                TXT_HUB_SSH_SECURITY_ERROR,
                text_color(error, en_color.BRIGHT_RED),
            ))

        self.menu = [c_menu_title_label(TXT_HUB_SSH_SECURITY_ACCOUNTS)]
        header = self._header()
        self.menu.append(c_menu_item(text_color(header, en_color.BRIGHT_BLACK)))
        self.menu.append(c_menu_item(text_color("-" * len(header), en_color.BRIGHT_BLACK)))

        start = self.page * self.pageItemsCount
        page_rows = rows[start:start + self.pageItemsCount]
        for idx, row in enumerate(page_rows):
            self.menu.append(c_menu_item(
                text_color(self._row(row), self._risk_color(row.account.risk)),
                str(idx),
                self.showDetail,
                None,
                row,
            ))
        if not page_rows:
            self.menu.append(c_menu_item(
                text_color(TXT_HUB_SSH_SECURITY_EMPTY, en_color.BRIGHT_YELLOW)
            ))

        self.menu.extend([
            None,
            c_menu_item(TXT_HUB_SSH_SECURITY_SET_FILTER, "f", self.setFilter),
        ])
        self.afterMenu = [
            "-",
            (TXT_HUB_SSH_SECURITY_PAGE, f"{self.page + 1} / {max_page + 1}"),
            (TXT_HUB_SSH_SECURITY_NAV, "PgUp/PgDn, Home/End, F3/F = filter"),
            (TXT_HUB_SSH_SECURITY_LEGEND, TXT_HUB_SSH_SECURITY_LEGEND_VALUE),
        ]

    def pageUp(self, item: c_menu_item) -> None:
        self._set_page(self.page - 1, len(self._load()))

    def pageDown(self, item: c_menu_item) -> None:
        self._set_page(self.page + 1, len(self._load()))

    def toTop(self, item: c_menu_item) -> None:
        self._set_page(0, len(self._load()))

    def toBottom(self, item: c_menu_item) -> None:
        rows = self._load()
        self._set_page(self._max_page(len(rows)), len(rows))

    def setFilter(self, item: c_menu_item) -> None:
        reset()
        value = get_input(
            TXT_HUB_SSH_SECURITY_FILTER_PROMPT,
            accept_empty=True,
            clearScreen=True,
            titleNote=TXT_HUB_SSH_SECURITY_FILTER_NOTE,
        )
        if value is None:
            return None
        self.filterText = value.strip()
        self.page = 0
        self._selectedItem = None
        self.menuRecycle = True
        return None

    def showDetail(self, item: c_menu_item) -> None:
        row = item.data
        account = row.account
        cls()
        print(TXT_HUB_SSH_SECURITY_DETAIL_TITLE)
        print()
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_HOST}: {_host(row)}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_USER}: {account.username} ({account.role})")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_KEYS}: {account.authorized_keys}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_PWD}: {account.password_state}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_TOTP}: {account.totp_state}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_AUTH}: {_auth(account)}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_NOPASSWD}: {'yes' if account.sudo_nopasswd else 'no'}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_RISK}: {account.risk}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_REASON}: {account.risk_reason or '-'}")
        print(f"{TXT_HUB_SSH_SECURITY_DETAIL_SEEN}: {row.last_seen_at or '-'}")
        anyKey()
        return None
