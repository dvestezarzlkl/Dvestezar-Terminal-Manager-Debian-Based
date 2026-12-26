from __future__ import annotations

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_block_items, c_menu_item, c_menu_title_label
from libs.JBLibs.input import anyKey, get_input, reset
from libs.JBLibs.term import TerminalKey, cls, en_color, text_color

from .database import HubDatabase
from .managed_user_profile_admin import (
    HubManagedUserProfileAdmin,
    MANAGED_USER_PROFILE_READ_PERMISSION,
)
from .models import HubManagedUserProfileActor
from .settings import HubSettings


_PAGE_SIZE = 25
_HOST_WIDTH = 22
_USER_WIDTH = 16
_MODE_WIDTH = 15
_PROFILE_WIDTH = 18


def _fit(value: str, width: int) -> str:
    value = str(value or "")
    if len(value) <= width:
        return value
    return value[: max(0, width - 3)] + "..."


class HubManagedUserProfilesMenu(c_menu):
    """Read-only cross-host managed user profile inventory."""

    idleExitSafe = True

    choiceBack = None
    ESC_is_quit = True
    minMenuWidth = 112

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

    @staticmethod
    def _actor() -> HubManagedUserProfileActor:
        # Local CLI view is intentionally read-only. Central mutations remain
        # reserved for an authenticated caller that constructs its own actor.
        return HubManagedUserProfileActor(
            "sys_apps-local-read",
            (MANAGED_USER_PROFILE_READ_PERMISSION,),
        )

    def _load(self):
        admin = HubManagedUserProfileAdmin(
            HubDatabase(HubSettings.from_cfg())
        )
        actor = self._actor()
        profiles = admin.list_profiles(actor)
        rows = list(admin.list_host_states(actor))
        needle = self.filterText.casefold().strip()
        if needle:
            rows = [
                row for row in rows
                if needle in " ".join((
                    row.hostname,
                    row.machine_id,
                    row.username,
                    row.ownership_mode,
                    row.profile_key,
                    row.drift_state,
                    row.audit_error,
                )).casefold()
            ]
        return profiles, rows

    @staticmethod
    def _drift_color(value: str) -> en_color:
        return {
            "in_sync": en_color.GREEN,
            "drift": en_color.BRIGHT_YELLOW,
            "unknown": en_color.BRIGHT_BLACK,
            "local": en_color.BRIGHT_BLACK,
            "unassigned": en_color.BRIGHT_BLACK,
        }.get(value, en_color.BRIGHT_BLACK)

    @staticmethod
    def _header() -> str:
        return (
            f"{'Host':<{_HOST_WIDTH}} | "
            f"{'User':<{_USER_WIDTH}} | "
            f"{'Mode':<{_MODE_WIDTH}} | "
            f"{'Profile':<{_PROFILE_WIDTH}} | "
            "Want | Cache | Applied | Drift"
        )

    @staticmethod
    def _row(row) -> str:
        return (
            f"{_fit(row.hostname or row.machine_id, _HOST_WIDTH):<{_HOST_WIDTH}} | "
            f"{_fit(row.username, _USER_WIDTH):<{_USER_WIDTH}} | "
            f"{_fit(row.ownership_mode, _MODE_WIDTH):<{_MODE_WIDTH}} | "
            f"{_fit(row.profile_key or '-', _PROFILE_WIDTH):<{_PROFILE_WIDTH}} | "
            f"{row.desired_revision:>4} | "
            f"{row.cached_revision:>5} | "
            f"{row.last_applied_revision:>7} | "
            f"{row.drift_state}"
        )

    def _max_page(self, count: int) -> int:
        return 0 if count <= 0 else (count - 1) // self.pageItemsCount

    def _set_page(self, page: int, count: int) -> None:
        self.page = max(0, min(page, self._max_page(count)))
        self._selectedItem = None
        self.menuRecycle = True

    def onShowMenu(self) -> None:
        error = ""
        profiles = ()
        rows = []
        try:
            profiles, rows = self._load()
        except Exception as exc:
            error = str(exc)

        max_page = self._max_page(len(rows))
        if self.page > max_page:
            self.page = max_page

        self.title = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        self.title.append(TXT_HUB_MANAGED_PROFILE_TITLE)
        self.subTitle = c_menu_block_items()
        self.subTitle.append((TXT_HUB_MANAGED_PROFILE_PROFILES, str(len(profiles))))
        self.subTitle.append((TXT_HUB_MANAGED_PROFILE_ASSIGNMENTS, str(len(rows))))
        self.subTitle.append((
            TXT_HUB_MANAGED_PROFILE_DRIFT_SUMMARY,
            " ".join((
                f"SYNC={sum(1 for row in rows if row.drift_state == 'in_sync')}",
                f"DRIFT={sum(1 for row in rows if row.drift_state == 'drift')}",
                f"UNK={sum(1 for row in rows if row.drift_state == 'unknown')}",
                f"LOCAL={sum(1 for row in rows if row.drift_state == 'local')}",
            )),
        ))
        self.subTitle.append((
            TXT_HUB_MANAGED_PROFILE_FILTER,
            self.filterText or TXT_HUB_MANAGED_PROFILE_FILTER_NONE,
        ))
        if error:
            self.subTitle.append((
                TXT_HUB_MANAGED_PROFILE_ERROR,
                text_color(error, en_color.BRIGHT_RED),
            ))

        self.menu = [
            c_menu_title_label(TXT_HUB_MANAGED_PROFILE_ASSIGNMENT_TABLE)
        ]
        header = self._header()
        self.menu.append(c_menu_item(text_color(header, en_color.BRIGHT_BLACK)))
        self.menu.append(c_menu_item(text_color("-" * len(header), en_color.BRIGHT_BLACK)))

        start = self.page * self.pageItemsCount
        page_rows = rows[start:start + self.pageItemsCount]
        for idx, row in enumerate(page_rows):
            self.menu.append(c_menu_item(
                text_color(self._row(row), self._drift_color(row.drift_state)),
                str(idx),
                self.showDetail,
                None,
                row,
            ))
        if not page_rows:
            self.menu.append(c_menu_item(
                text_color(TXT_HUB_MANAGED_PROFILE_EMPTY, en_color.BRIGHT_YELLOW)
            ))

        self.menu.extend([
            None,
            c_menu_item(
                TXT_HUB_MANAGED_PROFILE_SET_FILTER,
                "f",
                self.setFilter,
            ),
        ])
        self.afterMenu = [
            "-",
            (
                TXT_HUB_MANAGED_PROFILE_PAGE,
                f"{self.page + 1} / {max_page + 1}",
            ),
            (
                TXT_HUB_MANAGED_PROFILE_NAV,
                "PgUp/PgDn, Home/End, F3/F = filter",
            ),
            (
                TXT_HUB_MANAGED_PROFILE_READ_ONLY,
                TXT_HUB_MANAGED_PROFILE_READ_ONLY_VALUE,
            ),
        ]

    def pageUp(self, item: c_menu_item) -> None:
        _, rows = self._load()
        self._set_page(self.page - 1, len(rows))

    def pageDown(self, item: c_menu_item) -> None:
        _, rows = self._load()
        self._set_page(self.page + 1, len(rows))

    def toTop(self, item: c_menu_item) -> None:
        _, rows = self._load()
        self._set_page(0, len(rows))

    def toBottom(self, item: c_menu_item) -> None:
        _, rows = self._load()
        self._set_page(self._max_page(len(rows)), len(rows))

    def setFilter(self, item: c_menu_item) -> None:
        reset()
        value = get_input(
            TXT_HUB_MANAGED_PROFILE_FILTER_PROMPT,
            accept_empty=True,
            clearScreen=True,
            titleNote=TXT_HUB_MANAGED_PROFILE_FILTER_NOTE,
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
        cls()
        print(TXT_HUB_MANAGED_PROFILE_DETAIL_TITLE)
        print()
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_HOST}: {row.hostname or row.machine_id}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_USER}: {row.username}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_MODE}: {row.ownership_mode}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_PROFILE}: {row.profile_key or '-'}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_DESIRED}: {row.desired_revision} / {row.desired_sha256 or '-'}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_CACHE}: {row.cached_revision} / {row.cached_sha256 or '-'}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_OBSERVED}: {row.observed_sha256 or '-'}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_APPLIED}: {row.last_applied_revision}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_DRIFT}: {row.drift_state}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_ERROR}: {row.audit_error or '-'}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_REPORTED}: {row.reported_at or '-'}")
        print(f"{TXT_HUB_MANAGED_PROFILE_DETAIL_DETACHED}: {row.detached_at or '-'}")
        anyKey()
        return None
