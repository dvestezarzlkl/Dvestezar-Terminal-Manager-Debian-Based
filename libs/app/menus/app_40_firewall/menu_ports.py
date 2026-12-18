"""Revisitable editor for named and direct Firewall Manager port policies."""
from __future__ import annotations

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import (
    c_menu,
    c_menu_block_items,
    c_menu_item,
    onSelReturn,
)
from libs.JBLibs.input import confirm
from libs.app.network_lists import NetworkListError, normalize_name
from libs.app.port_lists import (
    DEFAULT_PATH,
    PortListError,
    PortLists,
    builtin_port_lists,
    load as load_port_lists,
    normalize_port_spec,
    save as save_port_lists,
)
from .menu_helpers import _PORT_INPUT_RE, pick, prompt


def _refs_label(refs: tuple[str, ...] | list[str]) -> str:
    return ", ".join(f"@{name}" for name in refs) or "*"


class PortListCatalogMenu(c_menu):
    """Manage user-owned named port groups without changing firewall rules."""

    ESC_is_quit = True
    choiceQuit = None
    minMenuWidth = 78

    def __init__(self, *, minMenuWidth: int = 78) -> None:
        super().__init__(
            minMenuWidth=minMenuWidth,
            quitEnable=False,
            title=TXT_FW_PORT_LISTS_TITLE,
        )
        self.catalog = PortLists({})

    def onShowMenu(self) -> None:
        try:
            self.catalog = load_port_lists()
            self.msg = ""
        except PortListError as exc:
            self.catalog = PortLists({})
            self.msg = TXT_FW_FAIL.format(reason=str(exc))
        self.subTitle = c_menu_block_items([
            (TXT_FW_PORT_LISTS_PATH, str(DEFAULT_PATH)),
            (TXT_FW_PORT_LISTS_COUNT, str(len(self.catalog.lists))),
        ])
        self.menu = [
            c_menu_item(TXT_FW_PORT_LIST_ADD, "a", self.add_list),
        ]
        for index, name in enumerate(sorted(self.catalog.lists), 1):
            values = ",".join(self.catalog.lists[name])
            self.menu.append(c_menu_item(
                f"{name}: {values}",
                str(index),
                self.list_action,
                data=name,
            ))

    def _save(self, catalog: PortLists) -> onSelReturn:
        try:
            save_port_lists(catalog)
        except (OSError, PortListError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        self.catalog = catalog
        self.menuRecycle = True
        return onSelReturn(ok=TXT_FW_PORT_LIST_SAVED)

    def _edit_values(self, name: str, current: str = "") -> tuple[str, ...] | None:
        value = prompt(
            TXT_FW_PORT_LIST_VALUES,
            width=self.minMenuWidth,
            current=current,
            required=True,
            max_len=1024,
            rgx=_PORT_INPUT_RE,
            title=TXT_FW_PORT_LISTS_TITLE,
        )
        if value is None:
            return None
        try:
            normalized = normalize_port_spec(value, f"port list {name}")
        except PortListError as exc:
            self.msg = TXT_FW_FAIL.format(reason=str(exc))
            return None
        return tuple(normalized.split(","))

    def add_list(self, _item: c_menu_item) -> onSelReturn:
        name = prompt(
            TXT_FW_PORT_LIST_NAME,
            width=self.minMenuWidth,
            required=True,
            max_len=63,
            title=TXT_FW_PORT_LISTS_TITLE,
        )
        if name is None:
            return onSelReturn()
        try:
            name = normalize_name(name)
        except NetworkListError as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        if name in self.catalog.lists:
            return onSelReturn().errRet(TXT_FW_PORT_LIST_EXISTS.format(name=name))
        values = self._edit_values(name)
        if values is None:
            return onSelReturn()
        candidate = PortLists({**self.catalog.lists, name: values})
        return self._save(candidate)

    def list_action(self, item: c_menu_item) -> onSelReturn:
        name = str(item.data or "")
        if name not in self.catalog.lists:
            return onSelReturn().errRet(TXT_FW_PORT_LIST_MISSING)
        action = pick(
            TXT_FW_PORT_LIST_ACTION,
            [
                ("e", TXT_FW_PORT_LIST_EDIT, "edit"),
                ("d", TXT_FW_PORT_LIST_DELETE, "delete"),
            ],
            self.minMenuWidth,
            title=TXT_FW_PORT_LISTS_TITLE,
        )
        if action is None:
            return onSelReturn()
        if action == "edit":
            values = self._edit_values(name, ",".join(self.catalog.lists[name]))
            if values is None:
                return onSelReturn()
            return self._save(PortLists({
                **self.catalog.lists,
                name: values,
            }))
        if not confirm(TXT_FW_PORT_LIST_DELETE_CONFIRM.format(name=name)):
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        return self._save(PortLists({
            key: value for key, value in self.catalog.lists.items() if key != name
        }))


class FirewallPortEditorMenu(c_menu):
    """Edit one source/destination port expression and its named references."""

    ESC_is_quit = True
    choiceQuit = None
    minMenuWidth = 78

    def __init__(
        self,
        direction: str,
        direct: str = "",
        refs: tuple[str, ...] = (),
        *,
        minMenuWidth: int = 78,
    ) -> None:
        self.direction = direction
        self.direct = direct
        self.refs = tuple(refs)
        self.result: tuple[str, tuple[str, ...]] | None = None
        self.catalog = PortLists({})
        self.ssh_ports: tuple[int, ...] = ()
        title = (
            TXT_FW_EDITOR_SOURCE_PORTS_TITLE
            if direction == "source"
            else TXT_FW_EDITOR_DEST_PORTS_TITLE
        )
        super().__init__(
            minMenuWidth=minMenuWidth,
            quitEnable=False,
            title=title,
        )

    @property
    def _title(self) -> str:
        return (
            TXT_FW_EDITOR_SOURCE_PORTS_TITLE
            if self.direction == "source"
            else TXT_FW_EDITOR_DEST_PORTS_TITLE
        )

    def onShowMenu(self) -> None:
        try:
            self.catalog = load_port_lists()
            self.msg = ""
        except PortListError as exc:
            self.catalog = PortLists({})
            self.msg = TXT_FW_FAIL.format(reason=str(exc))
        try:
            from libs.JBLibs.ssh_security import get_ssh_ports
            self.ssh_ports = get_ssh_ports()
        except (ImportError, OSError):
            self.ssh_ports = ()
        direct_label = self.direct or "*"
        self.subTitle = c_menu_block_items([
            (TXT_FW_EDITOR_PORT_DIRECT, direct_label),
            (TXT_FW_EDITOR_PORT_REFERENCES, _refs_label(self.refs)),
            (TXT_FW_EDITOR_PORT_SSH_CONFIGURED, ",".join(
                str(port) for port in self.ssh_ports
            ) or "?"),
        ])
        self.menu = [
            c_menu_item(
                TXT_FW_EDITOR_PORT_PREDEFINED,
                "p",
                self.choose_builtin,
                atRight=self._group_label(self._builtin_names()),
            ),
            c_menu_item(
                TXT_FW_EDITOR_PORT_CUSTOM_GROUPS,
                "l",
                self.choose_custom,
                atRight=self._group_label(tuple(sorted(self.catalog.lists))),
            ),
            c_menu_item(
                TXT_FW_EDITOR_PORT_DIRECT,
                "d",
                self.edit_direct,
                atRight=direct_label,
            ),
            c_menu_item(
                TXT_FW_EDITOR_PORT_APPLY,
                "s",
                self.apply_selection,
            ),
        ]

    def _builtin_names(self) -> tuple[str, ...]:
        return (*builtin_port_lists(), "ssh_cfg")

    def _group_label(self, names: tuple[str, ...]) -> str:
        selected = [name for name in names if name in self.refs]
        return _refs_label(selected)

    def _select_group(
        self,
        names: tuple[str, ...],
        *,
        title: str,
        manage: bool = False,
    ) -> tuple[str, ...] | None:
        selected = {name for name in self.refs if name in names}
        available = list(names)
        if manage:
            builtin_names = set(self._builtin_names())
            for name in self.refs:
                if name not in available and name not in builtin_names:
                    available.append(name)
                    selected.add(name)
        while True:
            values = self.catalog.available(ssh_ports=self.ssh_ports)
            options = [
                (
                    str(index),
                    f"[{'x' if name in selected else ' '}] {name} "
                    f"({','.join(values.get(name, ())) or '?'})",
                    ("toggle", name),
                )
                for index, name in enumerate(available, 1)
            ]
            options.extend([
                ("s", TXT_FW_EDITOR_PORT_SAVE, ("save", "")),
                ("c", TXT_FW_EDITOR_PORT_CLEAR, ("clear", "")),
            ])
            if manage:
                options.append(("m", TXT_FW_EDITOR_PORT_MANAGE, ("manage", "")))
            choice = pick(
                title,
                options,
                self.minMenuWidth,
                title=self._title,
                context={
                    TXT_FW_EDITOR_PORT_REFERENCES: _refs_label(
                        tuple(name for name in available if name in selected)
                    )
                },
            )
            if choice is None:
                return None
            action, name = choice
            if action == "toggle":
                if name in selected:
                    selected.remove(name)
                else:
                    selected.add(name)
            elif action == "clear":
                selected.clear()
            elif action == "manage":
                catalog_menu = PortListCatalogMenu(minMenuWidth=self.minMenuWidth)
                error = catalog_menu.run()
                if error:
                    self.msg = TXT_FW_FAIL.format(reason=error)
                else:
                    self.menuRecycle = True
                return None
            else:
                return tuple(name for name in available if name in selected)

    def _replace_group(
        self,
        names: tuple[str, ...],
        selected: tuple[str, ...],
    ) -> None:
        self.refs = tuple(
            name for name in self.refs if name not in names
        ) + tuple(selected)

    def choose_builtin(self, _item: c_menu_item) -> onSelReturn:
        names = self._builtin_names()
        selected = self._select_group(
            names,
            title=TXT_FW_EDITOR_PORT_SELECT_PREDEFINED,
        )
        if selected is not None:
            self._replace_group(names, selected)
        return onSelReturn()

    def choose_custom(self, _item: c_menu_item) -> onSelReturn:
        names = tuple(sorted(self.catalog.lists))
        selected = self._select_group(
            names,
            title=TXT_FW_EDITOR_PORT_SELECT_CUSTOM,
            manage=True,
        )
        if selected is not None:
            self._replace_group(names, selected)
        return onSelReturn()

    def edit_direct(self, _item: c_menu_item) -> onSelReturn:
        value = prompt(
            TXT_FW_EDITOR_PORT_DIRECT_PROMPT,
            width=self.minMenuWidth,
            current=self.direct,
            required=False,
            max_len=1024,
            rgx=_PORT_INPUT_RE,
            title=self._title,
            context={TXT_FW_EDITOR_PORT_REFERENCES: _refs_label(self.refs)},
        )
        if value is not None:
            self.direct = value
        return onSelReturn()

    def apply_selection(self, _item: c_menu_item) -> onSelReturn:
        try:
            self.direct = normalize_port_spec(self.direct, "direct ports")
        except PortListError as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        self.result = (self.direct, tuple(self.refs))
        return onSelReturn(endMenu=True)
