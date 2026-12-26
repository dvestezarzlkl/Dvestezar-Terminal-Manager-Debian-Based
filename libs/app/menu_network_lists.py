"""Shared SysApps menu for named IPv4/IPv6 CIDR lists."""
from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_item, c_menu_block_items, c_menu_title_label, onSelReturn
from libs.JBLibs.input import (
    anyKey, confirm, edit_ip_cidr_list, get_input, select, select_item,
)
from libs.JBLibs.term import text_color, en_color
from libs.app.network_lists import (
    NetworkListError, NetworkLists, load as load_network_lists,
    normalize_name, save as save_network_lists,
)
from libs.app.network_lists_sync import load_state, mark_dirty
from libs.app.hub.runtime import hub_runtime


class menu_network_lists(c_menu):

    idleExitSafe = True
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def onShowMenu(self):
        try:
            cfg = load_network_lists()
            error = ""
        except NetworkListError as exc:
            cfg = NetworkLists({})
            error = str(exc)
        try:
            hub_state = load_state()
            if hub_state.dirty:
                hub_status = TXT_NETLIST_HUB_DIRTY.format(
                    revision=hub_state.hub_revision,
                    error=hub_state.last_error or "-",
                )
            elif hub_state.hub_revision:
                hub_status = TXT_NETLIST_HUB_SYNCED.format(
                    revision=hub_state.hub_revision
                )
            else:
                hub_status = TXT_NETLIST_HUB_LOCAL
        except NetworkListError as exc:
            hub_status = TXT_NETLIST_HUB_ERROR.format(reason=str(exc))

        self.title = c_menu_block_items([
            (TXT_NETLIST_TITLE, "c"),
            "-",
            (TXT_NETLIST_COUNT, str(len(cfg.lists))),
            (TXT_NETLIST_STATUS, error or TXT_NETLIST_OK),
            (TXT_NETLIST_HUB_STATUS, hub_status),
        ])
        self.menu = [c_menu_title_label(TXT_NETLIST_LISTS)]
        for idx, (name, values) in enumerate(sorted(cfg.lists.items())):
            self.menu.append(c_menu_item(
                name, str(idx), self.edit_list, data=name,
                atRight=str(len(values)),
            ))
        self.menu.extend([
            None,
            c_menu_item(TXT_NETLIST_ADD, "a", self.add_list),
            c_menu_item(TXT_NETLIST_DELETE, "d", self.delete_list),
            c_menu_item(TXT_NETLIST_SYNC_NOW, "s", self.sync_now),
        ])

    def _saved_and_sync(self, message: str) -> onSelReturn:
        mark_dirty()
        ok, detail = hub_runtime.sync_network_lists_now()
        self.menuRecycle = True
        if ok:
            return onSelReturn().okRet(
                TXT_NETLIST_SAVED_SYNCED.format(message=message, detail=detail)
            )
        return onSelReturn().okRet(
            TXT_NETLIST_SAVED_PENDING.format(message=message, detail=detail)
        )

    def sync_now(self, selItem: c_menu_item) -> onSelReturn:
        del selItem
        ok, detail = hub_runtime.sync_network_lists_now()
        self.menuRecycle = True
        if ok:
            return onSelReturn().okRet(detail)
        return onSelReturn().errRet(
            TXT_NETLIST_SYNC_FAILED.format(reason=detail)
        )

    def add_list(self, selItem: c_menu_item) -> None | onSelReturn:
        name = get_input(TXT_NETLIST_ID, clearScreen=True)
        if name is None:
            return None
        try:
            name = normalize_name(name)
            cfg = load_network_lists()
            if name in cfg.lists:
                return TXT_NETLIST_EXISTS.format(name=name)
            values = edit_ip_cidr_list(
                (),
                title=TXT_NETLIST_EDITOR_TITLE.format(name=name),
                allowEmpty=False,
            )
            if values is None:
                return None
            lists = dict(cfg.lists)
            lists[name] = values
            save_network_lists(NetworkLists(lists))
            return self._saved_and_sync(TXT_NETLIST_SAVED.format(name=name))
        except NetworkListError as exc:
            return str(exc)

    def delete_list(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        try:
            cfg = load_network_lists()
            if not cfg.lists:
                return onSelReturn().errRet(TXT_NETLIST_NO_LISTS)
            selected = select(
                TXT_NETLIST_DELETE_SELECT,
                [
                    select_item(
                        name,
                        data=name,
                    )
                    for name in sorted(cfg.lists)
                ],
                title=TXT_NETLIST_TITLE,
                processingText="",
            ).item
            if selected is None:
                return None
            name = str(selected.data)
            if not confirm(TXT_NETLIST_DELETE_CONFIRM.format(name=name)):
                return None
            lists = dict(cfg.lists)
            if name not in lists:
                return onSelReturn().errRet(
                    TXT_NETLIST_MISSING.format(name=name)
                )
            del lists[name]
            save_network_lists(NetworkLists(lists))
            return self._saved_and_sync(
                TXT_NETLIST_DELETED.format(name=name)
            )
        except NetworkListError as exc:
            return str(exc)

    def edit_list(self, selItem: c_menu_item) -> None | onSelReturn:
        name = str(selItem.data)
        try:
            cfg = load_network_lists()
            values = cfg.lists.get(name)
            if values is None:
                return TXT_NETLIST_MISSING.format(name=name)
            new_values = edit_ip_cidr_list(
                values,
                title=TXT_NETLIST_EDITOR_TITLE.format(name=name),
                allowEmpty=False,
            )
            if new_values is None:
                return None
            lists = dict(cfg.lists)
            lists[name] = new_values
            save_network_lists(NetworkLists(lists))
            return self._saved_and_sync(TXT_NETLIST_SAVED.format(name=name))
        except NetworkListError as exc:
            return str(exc)


def network_lists_menu_item(choice: str = "lists") -> c_menu_item:
    """Open the same catalog from every consumer, with a compact live count."""
    try:
        count = str(len(load_network_lists().lists))
    except NetworkListError:
        count = TXT_NETLIST_STATUS_ERROR
    return c_menu_item(
        text_color(TXT_NETLIST_MENU, en_color.BRIGHT_CYAN),
        choice,
        menu_network_lists(),
        atRight=count,
    )
