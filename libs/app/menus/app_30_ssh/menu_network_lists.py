from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey, confirm, get_input
from libs.JBLibs.term import cls, text_color, en_color
from libs.app.network_lists import (
    NetworkListError, NetworkLists, load as load_network_lists,
    normalize_name, normalize_network, save as save_network_lists,
)
from libs.app.network_lists_sync import load_state, mark_dirty
from libs.app.hub.runtime import hub_runtime
from .ssh_menu import ssh_menu


class menu_network_lists(ssh_menu):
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

        self._setAppHeader(
            TXT_NETLIST_TITLE,
            "",
            c_menu_block_items([
                (TXT_NETLIST_COUNT, str(len(cfg.lists))),
                (TXT_NETLIST_STATUS, error or TXT_NETLIST_OK),
                (TXT_NETLIST_HUB_STATUS, hub_status),
            ]),
        )
        self.menu = [c_menu_title_label(TXT_NETLIST_LISTS)]
        for idx, (name, values) in enumerate(sorted(cfg.lists.items())):
            self.menu.append(c_menu_item(
                name, str(idx), self.edit_list, data=name,
                atRight=", ".join(values),
            ))
        self.menu.extend([
            None,
            c_menu_item(TXT_NETLIST_ADD, "a", self.add_list),
            c_menu_item(TXT_NETLIST_SYNC_NOW, "s", self.sync_now),
        ])

    @staticmethod
    def _parse_values(value: str) -> tuple[str, ...]:
        result = []
        seen = set()
        for raw in value.split(","):
            if not raw.strip():
                continue
            normalized = normalize_network(raw)
            if normalized not in seen:
                seen.add(normalized)
                result.append(normalized)
        if not result:
            raise NetworkListError(TXT_NETLIST_EMPTY)
        return tuple(result)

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
            raw = get_input(TXT_NETLIST_VALUES, titleNote=TXT_NETLIST_VALUES_NOTE)
            if raw is None:
                return None
            values = self._parse_values(raw)
            lists = dict(cfg.lists)
            lists[name] = values
            save_network_lists(NetworkLists(lists))
            return self._saved_and_sync(TXT_NETLIST_SAVED.format(name=name))
        except NetworkListError as exc:
            return str(exc)

    def edit_list(self, selItem: c_menu_item) -> None | onSelReturn:
        name = str(selItem.data)
        try:
            cfg = load_network_lists()
            values = cfg.lists.get(name)
            if values is None:
                return TXT_NETLIST_MISSING.format(name=name)
            cls()
            print(TXT_NETLIST_CURRENT.format(name=name, values=", ".join(values)))
            raw = get_input(
                TXT_NETLIST_VALUES,
                titleNote=TXT_NETLIST_EDIT_NOTE,
                accept_empty=True,
            )
            if raw is None:
                return None
            if raw.strip() == "":
                if not confirm(TXT_NETLIST_DELETE_CONFIRM.format(name=name)):
                    return None
                lists = dict(cfg.lists)
                del lists[name]
                save_network_lists(NetworkLists(lists))
                return self._saved_and_sync(
                    TXT_NETLIST_DELETED.format(name=name)
                )
            new_values = self._parse_values(raw)
            lists = dict(cfg.lists)
            lists[name] = new_values
            save_network_lists(NetworkLists(lists))
            return self._saved_and_sync(TXT_NETLIST_SAVED.format(name=name))
        except NetworkListError as exc:
            return str(exc)
