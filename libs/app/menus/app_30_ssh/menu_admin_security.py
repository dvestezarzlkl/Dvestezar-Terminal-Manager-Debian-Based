from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_item, c_menu_block_items, c_menu_title_label
from libs.JBLibs.input import get_input, reset
from libs.JBLibs.ssh_security import AdminAccountState, inspect_admin_accounts
from libs.JBLibs.systemUserManager import sshUser
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import TerminalKey, text_color, en_color
from .ssh_menu import ssh_menu, sshMenu_data
from .menu_user_edit import menu_user_edit
from .menu_root_security import menu_root_security
from .menu_security_wizard import run_security_wizard
from .security_profiles import assess_profile, effective_totp_required
from .security_summary import AdminSecuritySummary, summarize_account
from .totp_manager import managed_user_enabled


_USER_WIDTH = 20
_AUTH_WIDTH = 32
_PAGE_SIZE = 25


class _AdminAuditLegend(c_menu):
    """Describe audit values without contributing to the audit menu width."""

    idleExitSafe = True

    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def onShowMenu(self) -> None:
        self.title = TXT_ADMIN_LEGEND_TITLE
        fields = {
            "column": TableField(TXT_ADMIN_LEGEND_COLUMN),
            "code": TableField(TXT_ADMIN_LEGEND_CODE),
            "description": TableField(TXT_ADMIN_LEGEND_DESCRIPTION),
        }
        sections = (
            (TXT_ADMIN_TABLE_PASSWORD, TXT_ADMIN_LEGEND_PWD),
            ("TOTP", TXT_ADMIN_LEGEND_TOTP),
            ("AUTH", TXT_ADMIN_LEGEND_AUTH),
            (TXT_ADMIN_TABLE_RISK, TXT_ADMIN_LEGEND_RISK),
        )
        data = (
            (title if index == 0 else "", code, description)
            for title, entries in sections
            for index, (code, description) in enumerate(entries)
        )
        heading, *rows = render_table_rows(data, fields).rows
        self.menu = [
            c_menu_item(text_color(heading, en_color.BRIGHT_CYAN)),
            *(c_menu_item(row) for row in rows),
        ]
        self.afterMenu = [(TXT_ADMIN_PROBE, "127.0.0.1 / localhost")]


class menu_admin_security(ssh_menu):
    """Read-only overview of accounts with administrative privileges."""

    idleExitSafe = True

    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True
    minMenuWidth = 88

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

    def _collect(self) -> list[tuple[AdminAccountState, AdminSecuritySummary]]:
        rows: list[tuple[AdminAccountState, AdminSecuritySummary]] = []
        needle = self.filterText.casefold().strip()
        for state in inspect_admin_accounts():
            managed_totp = managed_user_enabled(state.username)
            profile = assess_profile(
                state,
                managed_totp_required=managed_totp,
            )
            effective_totp = effective_totp_required(
                state,
                managed_required=managed_totp,
            )
            summary = summarize_account(
                state,
                totp_required=effective_totp,
                source_restricted=profile.hardened,
                profile_secure=profile.matches,
            )
            haystack = " ".join((
                summary.username,
                summary.role,
                summary.password_state,
                summary.totp_state,
                summary.auth_compact,
                summary.risk,
                summary.risk_reason,
            )).casefold()
            if needle and needle not in haystack:
                continue
            rows.append((state, summary))
        return rows

    def _max_page(self, count: int) -> int:
        if count <= 0:
            return 0
        return (count - 1) // self.pageItemsCount

    def _set_page(self, page: int, count: int) -> None:
        self.page = max(0, min(page, self._max_page(count)))
        self._selectedItem = None
        self.menuRecycle = True

    def onShowMenu(self) -> None:
        rows = self._collect()
        max_page = self._max_page(len(rows))
        if self.page > max_page:
            self.page = max_page

        self._setAppHeader(
            TXT_ADMIN_TITLE,
            "",
            c_menu_block_items([
                (TXT_ADMIN_COUNT, str(len(rows))),
                (TXT_ADMIN_NOTE, TXT_ADMIN_READ_ONLY),
                (TXT_ADMIN_FILTER, self.filterText or TXT_ADMIN_FILTER_NONE),
            ]),
        )

        self.menu = [
            c_menu_item(
                text_color(TXT_SECURITY_WIZARD_MENU, color=en_color.CYAN),
                "wizard",
                run_security_wizard,
            ),
            c_menu_item(TXT_ROOT_MENU, "root", menu_root_security()),
            None,
            c_menu_title_label(TXT_ADMIN_ACCOUNTS),
        ]

        start = self.page * self.pageItemsCount
        page_rows = rows[start:start + self.pageItemsCount]
        fields = {
            "username": TableField(TXT_USER_TABLE_USER, max_width=_USER_WIDTH),
            "role": TableField(TXT_ADMIN_TABLE_ROLE),
            "keys": TableField(TXT_ADMIN_TABLE_KEYS, align="right"),
            "password": TableField(TXT_ADMIN_TABLE_PASSWORD),
            "totp": TableField("TOTP"),
            "auth": TableField("AUTH", max_width=_AUTH_WIDTH),
            "risk": TableField(TXT_ADMIN_TABLE_RISK),
        }
        data_rows = (
            (summary.username, summary.role, summary.authorized_keys, summary.password_state,
             summary.totp_state, summary.auth_compact, summary.risk)
            for _, summary in page_rows
        )
        heading, *table_rows = render_table_rows(data_rows, fields).rows
        self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_CYAN)))
        for local_idx, ((state, _), row) in enumerate(zip(page_rows, table_rows, strict=True)):
            try:
                user = sshUser(state.username)
                target = menu_user_edit()
                data = sshMenu_data(user)
            except Exception:
                target = None
                data = None
            self.menu.append(c_menu_item(
                row,
                str(local_idx),
                target,
                None,
                data,
            ))

        if not page_rows:
            self.menu.append(c_menu_item(
                text_color(TXT_ADMIN_NO_ROWS, color=en_color.BRIGHT_YELLOW)
            ))

        self.menu.extend([
            None,
            c_menu_item(TXT_ADMIN_SET_FILTER, "f", self.setFilter),
            c_menu_item(TXT_ADMIN_LEGEND_TITLE, "l", _AdminAuditLegend()),
        ])

        total_pages = max_page + 1
        self.afterMenu = [
            "-",
            (TXT_ADMIN_PAGE, f"{self.page + 1} / {total_pages}"),
            (TXT_ADMIN_NAV, TXT_ADMIN_NAV_VALUE),
        ]

    def pageUp(self, item: c_menu_item) -> None:
        rows = self._collect()
        self._set_page(self.page - 1, len(rows))

    def pageDown(self, item: c_menu_item) -> None:
        rows = self._collect()
        self._set_page(self.page + 1, len(rows))

    def toTop(self, item: c_menu_item) -> None:
        rows = self._collect()
        self._set_page(0, len(rows))

    def toBottom(self, item: c_menu_item) -> None:
        rows = self._collect()
        self._set_page(self._max_page(len(rows)), len(rows))

    def setFilter(self, item: c_menu_item) -> None:
        reset()
        value = get_input(
            TXT_ADMIN_FILTER_PROMPT,
            accept_empty=True,
            clearScreen=True,
            titleNote=TXT_ADMIN_FILTER_NOTE,
        )
        if value is None:
            return None
        self.filterText = value.strip()
        self.page = 0
        self._selectedItem = None
        self.menuRecycle = True
        return None
