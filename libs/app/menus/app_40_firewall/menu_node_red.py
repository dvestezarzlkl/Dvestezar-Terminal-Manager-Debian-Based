"""Firewall Manager UI for Node-RED instance port bindings."""
from __future__ import annotations

from dataclasses import replace

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import (
    c_menu,
    c_menu_block_items,
    c_menu_item,
    c_menu_title_label,
    onSelReturn,
)
from libs.JBLibs.input import confirm, get_input, select, select_item
from libs.JBLibs.term import en_color, text_color
from libs.app.network_lists import NetworkListError, load as load_network_lists

from .config import (
    FirewallConfig,
    FirewallConfigError,
    FirewallNodeRedAccess,
    delete_node_red_access,
    load_config,
    normalize_node_red_access,
    save_config,
    set_node_red_access,
)
from .hub_sync import sync_local_rules_best_effort
from .menu_helpers import color_rule_value, rule_enabled_label
from .node_red_access import (
    NodeRedInstance,
    discover_node_red_instances,
    node_red_access,
    node_red_instance,
    resolve_node_red_access,
)


def _mode(access: FirewallNodeRedAccess | None) -> str:
    if access is None:
        return TXT_FW_NODE_RED_NOT_CONFIGURED
    if access.allow_any:
        return TXT_FW_NODE_RED_MODE_ANY
    if access.source_lists:
        return TXT_FW_NODE_RED_MODE_LISTS
    if access.sources:
        return TXT_FW_NODE_RED_MODE_CIDR
    return TXT_FW_NODE_RED_MODE_NONE


def _state(access: FirewallNodeRedAccess | None, *, colored: bool = False) -> str:
    if access is None:
        return TXT_FW_NODE_RED_NOT_CONFIGURED
    label = rule_enabled_label(access.enabled)
    return color_rule_value(label) if colored else label


def _sources(access: FirewallNodeRedAccess | None) -> str:
    if access is None:
        return "-"
    if access.allow_any:
        return "*"
    return ", ".join((*access.sources, *(f"@{name}" for name in access.source_lists))) or "-"


def node_red_firewall_status(system_user: str) -> str:
    try:
        access = node_red_access(load_config(), system_user)
    except (OSError, FirewallConfigError):
        return "ERR"
    return _state(access)


class NodeRedFirewallListMenu(c_menu):

    idleExitSafe = True
    ESC_is_quit = True
    minMenuWidth = 78

    def onShowMenu(self) -> None:
        try:
            cfg = load_config()
            instances = discover_node_red_instances()
        except (OSError, FirewallConfigError) as exc:
            self.menu = [
                c_menu_item(
                    text_color(
                        TXT_FW_NODE_RED_LOAD_FAIL.format(reason=str(exc)),
                        en_color.BRIGHT_RED,
                    ),
                    enabled=False,
                )
            ]
            return

        access_map = {
            item.system_user: item for item in cfg.node_red_access
        }
        instance_map = {
            item.system_user: item for item in instances
        }
        self.subTitle = c_menu_block_items([
            (TXT_FW_NODE_RED_INSTANCE_COUNT, str(len(instances))),
            (TXT_FW_NODE_RED_CONFIGURED_COUNT, str(len(cfg.node_red_access))),
            (TXT_FW_NODE_RED_APPLY_STATE, TXT_FW_NODE_RED_APPLY_NOTE),
        ])
        self.menu = [c_menu_title_label(TXT_FW_NODE_RED_SECTION)]

        index = 1
        for instance in instances:
            access = access_map.get(instance.system_user)
            label = TXT_FW_NODE_RED_ITEM.format(
                title=instance.title,
                user=instance.system_user,
                port=instance.port,
                state=_state(access, colored=True),
                sources=_sources(access),
            )
            self.menu.append(c_menu_item(
                label,
                str(index),
                NodeRedFirewallInstanceMenu(),
                data=instance.system_user,
            ))
            index += 1

        for access in cfg.node_red_access:
            if access.system_user in instance_map:
                continue
            label = TXT_FW_NODE_RED_ORPHAN_ITEM.format(
                user=access.system_user,
                state=_state(access, colored=True),
                sources=_sources(access),
            )
            self.menu.append(c_menu_item(
                text_color(label, en_color.BRIGHT_RED),
                str(index),
                NodeRedFirewallInstanceMenu(),
                data=access.system_user,
            ))
            index += 1

        if index == 1:
            self.menu.append(c_menu_item(
                TXT_FW_NODE_RED_EMPTY,
                enabled=False,
            ))


class NodeRedFirewallInstanceMenu(c_menu):

    idleExitSafe = True
    ESC_is_quit = True
    minMenuWidth = 78
    system_user = ""

    def onEnterMenu(self) -> None:
        self.system_user = str(self._runSelItem.data or "").strip()

    def _load(self) -> tuple[FirewallConfig, FirewallNodeRedAccess | None, NodeRedInstance | None]:
        cfg = load_config()
        access = node_red_access(cfg, self.system_user)
        instance = node_red_instance(self.system_user)
        return cfg, access, instance

    def _save(self, cfg: FirewallConfig) -> onSelReturn:
        try:
            path = save_config(cfg)
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(
                TXT_FW_FAIL.format(reason=str(exc))
            )
        sync_local_rules_best_effort()
        self.menuRecycle = True
        return onSelReturn(ok=TXT_FW_NODE_RED_SAVED.format(path=path))

    def onShowMenu(self) -> None:
        try:
            cfg, access, instance = self._load()
        except (OSError, FirewallConfigError) as exc:
            self.menu = [
                c_menu_item(
                    text_color(
                        TXT_FW_NODE_RED_LOAD_FAIL.format(reason=str(exc)),
                        en_color.BRIGHT_RED,
                    ),
                    enabled=False,
                )
            ]
            return

        self.title = c_menu_block_items([
            (TXT_FW_NODE_RED_INSTANCE, self.system_user or "-"),
            (
                TXT_FW_NODE_RED_TITLE,
                instance.title if instance is not None else TXT_FW_NODE_RED_MISSING,
            ),
            (
                TXT_FW_NODE_RED_PORT,
                str(instance.port) if instance is not None else "-",
            ),
            (TXT_FW_NODE_RED_STATE, _state(access, colored=True)),
            (TXT_FW_NODE_RED_MODE, _mode(access)),
            (TXT_FW_NODE_RED_SOURCES, _sources(access)),
            (TXT_FW_NODE_RED_APPLY_STATE, TXT_FW_NODE_RED_APPLY_NOTE),
        ])

        self.menu = [c_menu_title_label(TXT_FW_NODE_RED_POLICY)]
        if access is not None:
            toggle = (
                TXT_FW_NODE_RED_DISABLE
                if access.enabled
                else TXT_FW_NODE_RED_ENABLE
            )
            self.menu.append(c_menu_item(
                text_color(toggle, en_color.BRIGHT_YELLOW),
                "t",
                self.toggle,
            ))

        if instance is not None:
            self.menu.append(c_menu_item(
                text_color(TXT_FW_NODE_RED_ADD_CIDR, en_color.BRIGHT_CYAN),
                "a",
                self.add_cidr,
            ))
            if access is not None and access.sources:
                self.menu.append(c_menu_item(
                    TXT_FW_NODE_RED_REMOVE_CIDR,
                    "r",
                    self.remove_cidr,
                ))
            self.menu.append(c_menu_item(
                TXT_FW_NODE_RED_ADD_LIST,
                "l",
                self.add_source_list,
            ))
            if access is not None and access.source_lists:
                self.menu.append(c_menu_item(
                    TXT_FW_NODE_RED_REMOVE_LIST,
                    "lr",
                    self.remove_source_list,
                ))
            self.menu.append(c_menu_item(
                text_color(TXT_FW_NODE_RED_SET_ANY, en_color.BRIGHT_RED),
                "any",
                self.set_any,
            ))

        if access is not None:
            self.menu.append(c_menu_item(
                TXT_FW_NODE_RED_DELETE,
                "d",
                self.delete_binding,
            ))

        if instance is None and access is not None:
            self.menu.insert(1, c_menu_item(
                text_color(TXT_FW_NODE_RED_ORPHAN_WARNING, en_color.BRIGHT_RED),
                enabled=False,
            ))

    def toggle(self, selItem: c_menu_item) -> onSelReturn:
        try:
            cfg, access, instance = self._load()
            if access is None:
                raise FirewallConfigError(
                    TXT_FW_NODE_RED_NOT_CONFIGURED
                )
            enabled = not access.enabled
            if enabled:
                if instance is None:
                    raise FirewallConfigError(TXT_FW_NODE_RED_MISSING)
                if not access.allow_any and not (access.sources or access.source_lists):
                    raise FirewallConfigError(
                        TXT_FW_NODE_RED_SOURCE_REQUIRED
                    )
            updated = normalize_node_red_access(
                replace(access, enabled=enabled)
            )
            if enabled and updated.source_lists:
                resolve_node_red_access(
                    FirewallConfig(node_red_access=(updated,)),
                    instances=(instance,),
                )
            return self._save(set_node_red_access(cfg, updated))
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(
                TXT_FW_FAIL.format(reason=str(exc))
            )

    def add_cidr(self, selItem: c_menu_item) -> onSelReturn:
        value = get_input(
            TXT_FW_NODE_RED_CIDR_PROMPT,
            titleNote=TXT_FW_NODE_RED_CIDR_NOTE,
        )
        if value is None:
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        value = value.strip()
        if not value:
            return onSelReturn().errRet(TXT_FW_CANCELLED)

        try:
            cfg, access, instance = self._load()
            if instance is None:
                raise FirewallConfigError(TXT_FW_NODE_RED_MISSING)
            if access is None:
                candidate = FirewallNodeRedAccess(
                    system_user=self.system_user,
                    enabled=True,
                    allow_any=False,
                    sources=(value,),
                )
            else:
                sources = tuple(access.sources)
                if value in sources and not access.allow_any:
                    raise FirewallConfigError(TXT_FW_NODE_RED_DUPLICATE_CIDR)
                candidate = replace(
                    access,
                    allow_any=False,
                    sources=(*sources, value) if not access.allow_any else (value,),
                )
            updated = normalize_node_red_access(candidate)
            return self._save(set_node_red_access(cfg, updated))
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(
                TXT_FW_FAIL.format(reason=str(exc))
            )

    def remove_cidr(self, selItem: c_menu_item) -> onSelReturn:
        try:
            cfg, access, _ = self._load()
            if access is None or not access.sources:
                raise FirewallConfigError(TXT_FW_NODE_RED_SOURCE_REQUIRED)
            options = [
                select_item(source, str(index), source)
                for index, source in enumerate(access.sources, start=1)
            ]
            selected = select(
                TXT_FW_NODE_RED_REMOVE_CIDR_PROMPT,
                options,
                self.minMenuWidth,
            )
            if not selected.item:
                return onSelReturn().errRet(TXT_FW_CANCELLED)
            source = str(selected.item.data)
            sources = tuple(item for item in access.sources if item != source)
            updated = normalize_node_red_access(replace(
                access,
                enabled=access.enabled and bool(sources or access.source_lists),
                sources=sources,
            ))
            return self._save(set_node_red_access(cfg, updated))
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(
                TXT_FW_FAIL.format(reason=str(exc))
            )

    def add_source_list(self, selItem: c_menu_item) -> onSelReturn:
        del selItem
        try:
            cfg, access, instance = self._load()
            if instance is None:
                raise FirewallConfigError(TXT_FW_NODE_RED_MISSING)
            catalog = load_network_lists()
            current = access or FirewallNodeRedAccess(
                system_user=self.system_user, enabled=True,
            )
            available = sorted(set(catalog.lists) - set(current.source_lists))
            if not available:
                return onSelReturn().errRet(TXT_FW_NODE_RED_NO_LISTS)
            selected = select(
                TXT_FW_NODE_RED_ADD_LIST,
                [select_item(name, data=name) for name in available],
                self.minMenuWidth,
            ).item
            if selected is None:
                return onSelReturn().errRet(TXT_FW_CANCELLED)
            updated = normalize_node_red_access(replace(
                current,
                allow_any=False,
                sources=() if current.allow_any else current.sources,
                source_lists=(*current.source_lists, str(selected.data)),
            ))
            # Validate the selected reference through the exact shared
            # materialization path, even when editing a disabled binding.
            resolve_node_red_access(
                FirewallConfig(node_red_access=(replace(updated, enabled=True),)),
                instances=(instance,),
                network_lists=catalog,
            )
            return self._save(set_node_red_access(cfg, updated))
        except (OSError, FirewallConfigError, NetworkListError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

    def remove_source_list(self, selItem: c_menu_item) -> onSelReturn:
        del selItem
        try:
            cfg, access, _ = self._load()
            if access is None or not access.source_lists:
                return onSelReturn().errRet(TXT_FW_NODE_RED_SOURCE_REQUIRED)
            selected = select(
                TXT_FW_NODE_RED_REMOVE_LIST,
                [select_item(name, data=name) for name in access.source_lists],
                self.minMenuWidth,
            ).item
            if selected is None:
                return onSelReturn().errRet(TXT_FW_CANCELLED)
            refs = tuple(name for name in access.source_lists if name != selected.data)
            updated = normalize_node_red_access(replace(
                access,
                enabled=access.enabled and bool(access.sources or refs),
                source_lists=refs,
            ))
            return self._save(set_node_red_access(cfg, updated))
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

    def set_any(self, selItem: c_menu_item) -> onSelReturn:
        if not confirm(
            TXT_FW_NODE_RED_ANY_CONFIRM,
            minMessageWidth=self.minMenuWidth,
        ):
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        try:
            cfg, access, instance = self._load()
            if instance is None:
                raise FirewallConfigError(TXT_FW_NODE_RED_MISSING)
            candidate = (
                FirewallNodeRedAccess(
                    system_user=self.system_user,
                    enabled=True,
                    allow_any=True,
                    sources=(),
                )
                if access is None
                else replace(access, allow_any=True, sources=(), source_lists=())
            )
            updated = normalize_node_red_access(candidate)
            return self._save(set_node_red_access(cfg, updated))
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(
                TXT_FW_FAIL.format(reason=str(exc))
            )

    def delete_binding(self, selItem: c_menu_item) -> onSelReturn:
        if not confirm(
            TXT_FW_NODE_RED_DELETE_CONFIRM.format(user=self.system_user),
            minMessageWidth=self.minMenuWidth,
        ):
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        try:
            cfg = load_config()
            return self._save(delete_node_red_access(
                cfg,
                self.system_user,
            ))
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(
                TXT_FW_FAIL.format(reason=str(exc))
            )
