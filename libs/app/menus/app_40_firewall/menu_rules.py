"""Interactive local standard Firewall Manager rule editor."""
from __future__ import annotations

from copy import deepcopy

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
from libs.JBLibs.input import confirm, select_check, select_item
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import en_color, text_color
from libs.app.network_lists import NetworkListError, load as load_network_lists

from .config import (
    FirewallConfig,
    FirewallConfigError,
    FirewallRule,
    append_rule,
    config_path,
    delete_rule,
    load_config,
    new_rule_id,
    normalize_rule,
    replace_rule,
    save_config,
)
from .hub_sync import sync_local_rules_best_effort
from .effective_config import resolve_local_firewall_config
from .menu_helpers import (
    color_rule_value,
    context_block,
    pick,
    pick_interface,
    prompt,
    render_progress,
    rule_enabled_label,
)
from .menu_ports import FirewallPortEditorMenu
from .menu_vpn import VpnServersMenu


def _source_label(rule: FirewallRule) -> str:
    return ", ".join((
        *((rule.source,) if rule.source else ()),
        *(f"@{name}" for name in rule.source_lists),
    )) or "*"


def _source_lists_label(rule: FirewallRule) -> str:
    return ", ".join(f"@{name}" for name in rule.source_lists) or "*"


def _destination_label(rule: FirewallRule) -> str:
    values = [*((rule.destination,) if rule.destination else ())]
    values.extend(f"@{name}" for name in rule.destination_lists)
    destination = ", ".join(values) or "*"
    return ("!" + destination) if rule.destination_invert else destination


def _destination_lists_label(rule: FirewallRule) -> str:
    return ", ".join(f"@{name}" for name in rule.destination_lists) or "*"


def _port_label(direct: str, refs: tuple[str, ...]) -> str:
    values = [*((f"{direct}",) if direct else ())]
    values.extend(f"@{name}" for name in refs)
    return ", ".join(values) or "*"


def _rule_row(rule: FirewallRule, vpn_names: dict[str, str]) -> dict[str, str]:
    source = _source_label(rule)
    if rule.src_ports or rule.source_port_lists:
        source += f" [{_port_label(rule.src_ports, rule.source_port_lists)}]"
    destination = _destination_label(rule)
    if rule.dst_ports or rule.destination_port_lists:
        destination += f" [{_port_label(rule.dst_ports, rule.destination_port_lists)}]"
    return {
        "state": rule_enabled_label(rule.enabled),
        "name": rule.name or TXT_FW_TABLE_RULE,
        "action": rule.action,
        "direction": rule.direction,
        "protocol": rule.protocol,
        "source": source,
        "destination": destination,
        "vpn": vpn_names.get(rule.vpn_server_id, "?") if rule.vpn_server_id else "-",
    }


def _rule_context(rule: FirewallRule) -> dict[str, str]:
    destination = rule.destination or "*"
    return {
        TXT_FW_EDITOR_NAME_ITEM: rule.name or "*",
        TXT_FW_EDITOR_ENABLED_ITEM: color_rule_value(rule_enabled_label(rule.enabled)),
        TXT_FW_EDITOR_CHAIN_ITEM: color_rule_value(rule.direction),
        TXT_FW_EDITOR_ACTION_ITEM: color_rule_value(rule.action),
        TXT_FW_EDITOR_PROTOCOL_ITEM: color_rule_value(rule.protocol),
        TXT_FW_EDITOR_FROM_ADDR_ITEM: rule.source or "*",
        TXT_FW_EDITOR_SOURCE_LIST_ITEM: _source_lists_label(rule),
        TXT_FW_EDITOR_FROM_PORT_ITEM: _port_label(
            rule.src_ports, rule.source_port_lists
        ),
        TXT_FW_EDITOR_TO_ADDR_ITEM: (
            ("!" if rule.destination_invert else "") + destination
        ),
        TXT_FW_EDITOR_DEST_LIST_ITEM: _destination_lists_label(rule),
        TXT_FW_EDITOR_DEST_MODE_ITEM: (
            TXT_FW_EDITOR_DEST_LIST_MODE
            if rule.destination_lists
            else TXT_FW_EDITOR_DEST_INVERT
            if rule.destination_invert
            else TXT_FW_EDITOR_DEST_NORMAL
            if rule.destination
            else "*"
        ),
        TXT_FW_EDITOR_TO_PORT_ITEM: _port_label(
            rule.dst_ports, rule.destination_port_lists
        ),
        TXT_FW_EDITOR_INTERFACE_ITEM: rule.interface or "*",
    }


def _confirm_rule(rule: FirewallRule, width: int) -> bool:
    width = max(
        width,
        render_progress(TXT_FW_STANDARD_FORM, _rule_context(rule), width),
    )
    return confirm(TXT_FW_EDITOR_CONFIRM_SAVE, minMessageWidth=width)


class FirewallRuleEditorMenu(c_menu):
    """Revisitable editor for one standard rule.

    The editor owns only an in-memory draft.  ``result`` is populated after
    explicit Save and is consumed by the parent rules menu, which performs the
    desired-state write and Hub synchronization.
    """

    ESC_is_quit = True
    minMenuWidth = 78

    def __init__(
        self,
        current: FirewallRule | None = None,
        *,
        minMenuWidth: int = 78,
    ) -> None:
        super().__init__(
            minMenuWidth=minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
        )
        self._editing_existing = current is not None
        self.draft = (
            replace(current)
            if current is not None
            else FirewallRule(new_rule_id(), "standard")
        )
        self.result: FirewallRule | None = None
        self._tested = False
        self._idle_saved_rule: FirewallRule = deepcopy(self.draft)

    @property
    def idleExitSafe(self) -> bool:
        return self.result is None and self.draft == self._idle_saved_rule

    def _context(self) -> dict[str, str]:
        return _rule_context(self.draft)

    def _display(self, value: object) -> str:
        return str(value) if value not in (None, "") else "*"

    def _ports_enabled(self) -> bool:
        return self.draft.protocol in {"tcp", "udp"}

    def _test_status(self) -> str:
        return (
            TXT_FW_EDITOR_TEST_VALID
            if self._tested
            else TXT_FW_EDITOR_TEST_NOT_RUN
        )

    def _update(self, **changes: object) -> onSelReturn:
        self.draft = replace(self.draft, **changes)
        self._tested = False
        return onSelReturn()

    def onShowMenu(self) -> None:
        self.subTitle = c_menu_block_items([
            (
                TXT_FW_EDITOR_MODE,
                TXT_FW_EDITOR_MODE_EDIT
                if self._editing_existing
                else TXT_FW_EDITOR_MODE_NEW,
            ),
            (TXT_FW_EDITOR_RULE_ID, self.draft.rule_id),
            (TXT_FW_EDITOR_TEST_STATUS, self._test_status()),
        ])

        ports_enabled = self._ports_enabled()
        source_lists_enabled = not bool(self.draft.vpn_server_id)
        destination_lists_enabled = (
            not bool(self.draft.vpn_server_id)
            and not self.draft.destination_invert
        )
        destination_enabled = bool(
            self.draft.destination or self.draft.destination_lists
        )
        self.menu = [
            c_menu_item(
                TXT_FW_EDITOR_NAME_ITEM,
                "n",
                self.edit_name,
                atRight=self._display(self.draft.name),
            ),
            c_menu_item(
                TXT_FW_EDITOR_ENABLED_ITEM,
                "e",
                self.edit_enabled,
                atRight=color_rule_value(rule_enabled_label(self.draft.enabled)),
            ),
            c_menu_item(
                TXT_FW_EDITOR_CHAIN_ITEM,
                "c",
                self.edit_direction,
                atRight=color_rule_value(self.draft.direction),
            ),
            c_menu_item(
                TXT_FW_EDITOR_ACTION_ITEM,
                "a",
                self.edit_action,
                atRight=color_rule_value(self.draft.action),
            ),
            c_menu_item(
                TXT_FW_EDITOR_PROTOCOL_ITEM,
                "p",
                self.edit_protocol,
                atRight=color_rule_value(self.draft.protocol),
            ),
            c_menu_item(
                TXT_FW_EDITOR_FROM_ADDR_ITEM,
                "f",
                self.edit_source,
                atRight=self._display(self.draft.source),
            ),
            c_menu_item(
                TXT_FW_EDITOR_SOURCE_LIST_ITEM,
                "l",
                self.edit_source_lists,
                enabled=source_lists_enabled,
                atRight=(
                    _source_lists_label(self.draft)
                    if source_lists_enabled
                    else TXT_FW_EDITOR_NOT_APPLICABLE
                ),
            ),
            c_menu_item(
                TXT_FW_EDITOR_FROM_PORT_ITEM,
                "r",
                self.edit_source_ports,
                enabled=ports_enabled,
                atRight=(
                    _port_label(
                        self.draft.src_ports, self.draft.source_port_lists
                    )
                    if ports_enabled
                    else TXT_FW_EDITOR_NOT_APPLICABLE
                ),
            ),
            c_menu_item(
                TXT_FW_EDITOR_TO_ADDR_ITEM,
                "t",
                self.edit_destination,
                atRight=(
                    ("!" if self.draft.destination_invert else "")
                    + self._display(self.draft.destination)
                ),
            ),
            c_menu_item(
                TXT_FW_EDITOR_DEST_LIST_ITEM,
                "d",
                self.edit_destination_lists,
                enabled=destination_lists_enabled,
                atRight=(
                    _destination_lists_label(self.draft)
                    if destination_lists_enabled
                    else TXT_FW_EDITOR_NOT_APPLICABLE
                ),
            ),
            c_menu_item(
                TXT_FW_EDITOR_DEST_MODE_ITEM,
                "m",
                self.edit_destination_mode,
                enabled=destination_enabled and not self.draft.destination_lists,
                atRight=(
                    TXT_FW_EDITOR_DEST_LIST_MODE
                    if self.draft.destination_lists
                    else TXT_FW_EDITOR_DEST_INVERT
                    if self.draft.destination_invert
                    else TXT_FW_EDITOR_DEST_NORMAL
                )
                if destination_enabled
                else TXT_FW_EDITOR_NOT_APPLICABLE,
            ),
            c_menu_item(
                TXT_FW_EDITOR_TO_PORT_ITEM,
                "o",
                self.edit_destination_ports,
                enabled=ports_enabled,
                atRight=(
                    _port_label(
                        self.draft.dst_ports, self.draft.destination_port_lists
                    )
                    if ports_enabled
                    else TXT_FW_EDITOR_NOT_APPLICABLE
                ),
            ),
            c_menu_item(
                TXT_FW_EDITOR_INTERFACE_ITEM,
                "i",
                self.edit_interface,
                atRight=self._display(self.draft.interface),
            ),
            c_menu_title_label(TXT_FW_EDITOR_OPERATIONS),
            c_menu_item(
                TXT_FW_EDITOR_TEST,
                "v",
                self.test_rule,
                atRight=self._test_status(),
            ),
            c_menu_item(
                TXT_FW_EDITOR_SAVE,
                "s",
                self.save_rule,
            ),
        ]

    def edit_name(self, _item: c_menu_item) -> onSelReturn:
        value = prompt(
            TXT_FW_EDITOR_NAME,
            width=self.minMenuWidth,
            current=self.draft.name,
            required=True,
            max_len=255,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        return self._update(name=value) if value is not None else onSelReturn()

    def edit_enabled(self, _item: c_menu_item) -> onSelReturn:
        value = pick(
            TXT_FW_EDITOR_ENABLED_PROMPT,
            [
                ("y", color_rule_value(rule_enabled_label(True)), True),
                ("n", color_rule_value(rule_enabled_label(False)), False),
            ],
            self.minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        return self._update(enabled=value) if value is not None else onSelReturn()

    def edit_direction(self, _item: c_menu_item) -> onSelReturn:
        value = pick(
            TXT_FW_EDITOR_DIRECTION,
            [
                ("i", color_rule_value("input", label=TXT_FW_EDITOR_DIR_INPUT), "input"),
                (
                    "f",
                    color_rule_value("forward", label=TXT_FW_EDITOR_DIR_FORWARD),
                    "forward",
                ),
                ("o", color_rule_value("output", label=TXT_FW_EDITOR_DIR_OUTPUT), "output"),
            ],
            self.minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        return self._update(direction=value) if value is not None else onSelReturn()

    def edit_action(self, _item: c_menu_item) -> onSelReturn:
        value = pick(
            TXT_FW_EDITOR_ACTION,
            [
                ("a", color_rule_value("allow", label=TXT_FW_EDITOR_ACTION_ALLOW), "allow"),
                ("d", color_rule_value("deny", label=TXT_FW_EDITOR_ACTION_DENY), "deny"),
                ("r", color_rule_value("reject", label=TXT_FW_EDITOR_ACTION_REJECT), "reject"),
            ],
            self.minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        return self._update(action=value) if value is not None else onSelReturn()

    def edit_protocol(self, _item: c_menu_item) -> onSelReturn:
        value = pick(
            TXT_FW_EDITOR_PROTOCOL,
            [
                ("a", TXT_FW_EDITOR_PROTO_ANY, "any"),
                ("t", color_rule_value("tcp"), "tcp"),
                ("u", color_rule_value("udp"), "udp"),
                ("i", "ICMP", "icmp"),
            ],
            self.minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        if value is None:
            return onSelReturn()
        if value not in {"tcp", "udp"}:
            return self._update(
                protocol=value,
                src_ports="",
                dst_ports="",
                source_port_lists=(),
                destination_port_lists=(),
            )
        return self._update(protocol=value)

    def edit_source(self, _item: c_menu_item) -> onSelReturn:
        value = prompt(
            TXT_FW_EDITOR_SOURCE_OPTIONAL,
            width=self.minMenuWidth,
            current=self.draft.source,
            required=False,
            max_len=64,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        return self._update(source=value) if value is not None else onSelReturn()

    def _choose_network_lists(
        self,
        current: tuple[str, ...],
        title: str,
    ) -> tuple[str, ...] | None:
        try:
            catalog = load_network_lists()
        except NetworkListError as exc:
            raise FirewallConfigError(str(exc)) from exc

        available = sorted(set(catalog.lists) | set(current))
        result = select_check(
            title, [select_item(name, data=name) for name in available], current,
            title=TXT_FW_STANDARD_FORM, width=self.minMenuWidth,
            save_label=TXT_FW_EDITOR_LIST_SAVE, clear_label=TXT_FW_EDITOR_LIST_CLEAR,
            context=lambda _selected: context_block(self._context()),
        )
        if result is None:
            return None
        retained = tuple(name for name in current if name in result.selected)
        return (*retained, *(name for name in result.selected if name not in retained))

    def _choose_source_lists(
        self,
        current: tuple[str, ...],
    ) -> tuple[str, ...] | None:
        return self._choose_network_lists(current, TXT_FW_EDITOR_SOURCE_LISTS)

    def edit_source_lists(self, _item: c_menu_item) -> onSelReturn:
        if self.draft.vpn_server_id:
            return onSelReturn().errRet(TXT_FW_EDITOR_NOT_APPLICABLE)
        try:
            value = self._choose_source_lists(self.draft.source_lists)
        except (FirewallConfigError, OSError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        return self._update(source_lists=value) if value is not None else onSelReturn()

    def edit_destination_lists(self, _item: c_menu_item) -> onSelReturn:
        if self.draft.vpn_server_id or self.draft.destination_invert:
            return onSelReturn().errRet(TXT_FW_EDITOR_DEST_LISTS_NOT_APPLICABLE)
        try:
            value = self._choose_network_lists(
                self.draft.destination_lists,
                TXT_FW_EDITOR_DEST_LISTS,
            )
        except (FirewallConfigError, OSError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        return (
            self._update(destination_lists=value)
            if value is not None
            else onSelReturn()
        )

    def edit_source_ports(self, _item: c_menu_item) -> onSelReturn:
        if not self._ports_enabled():
            return onSelReturn().errRet(TXT_FW_EDITOR_PORTS_NOT_APPLICABLE)
        editor = FirewallPortEditorMenu(
            "source",
            self.draft.src_ports,
            self.draft.source_port_lists,
            minMenuWidth=self.minMenuWidth,
        )
        error = editor.run()
        if error:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=error))
        if editor.result is None:
            return onSelReturn()
        direct, refs = editor.result
        return self._update(src_ports=direct, source_port_lists=refs)

    def edit_destination(self, _item: c_menu_item) -> onSelReturn:
        value = prompt(
            TXT_FW_EDITOR_DEST_OPTIONAL,
            width=self.minMenuWidth,
            current=self.draft.destination,
            required=False,
            max_len=64,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        if value is None:
            return onSelReturn()
        return self._update(
            destination=value,
            destination_invert=(self.draft.destination_invert if value else False),
        )

    def edit_destination_mode(self, _item: c_menu_item) -> onSelReturn:
        if self.draft.destination_lists:
            return onSelReturn().errRet(TXT_FW_EDITOR_DEST_LISTS_NOT_APPLICABLE)
        if not self.draft.destination:
            return onSelReturn().errRet(TXT_FW_EDITOR_DEST_MODE_NOT_APPLICABLE)
        value = pick(
            TXT_FW_EDITOR_DEST_MODE,
            [
                ("n", TXT_FW_EDITOR_DEST_NORMAL, False),
                ("x", TXT_FW_EDITOR_DEST_INVERT, True),
            ],
            self.minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
            context=self._context(),
        )
        return (
            self._update(destination_invert=bool(value))
            if value is not None
            else onSelReturn()
        )

    def edit_destination_ports(self, _item: c_menu_item) -> onSelReturn:
        if not self._ports_enabled():
            return onSelReturn().errRet(TXT_FW_EDITOR_PORTS_NOT_APPLICABLE)
        editor = FirewallPortEditorMenu(
            "destination",
            self.draft.dst_ports,
            self.draft.destination_port_lists,
            minMenuWidth=self.minMenuWidth,
        )
        error = editor.run()
        if error:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=error))
        if editor.result is None:
            return onSelReturn()
        direct, refs = editor.result
        return self._update(dst_ports=direct, destination_port_lists=refs)

    def edit_interface(self, _item: c_menu_item) -> onSelReturn:
        value = pick_interface(
            width=self.minMenuWidth,
            context=self._context(),
            current=self.draft.interface,
            allow_any=True,
            title=TXT_FW_STANDARD_FORM,
        )
        return self._update(interface=value) if value is not None else onSelReturn()

    def _validate(self) -> FirewallRule:
        rule = normalize_rule(self.draft)
        # Resolve the candidate read-only.  An explicitly disabled rule is
        # still checked with enabled=True when it references a shared list,
        # preserving the existing editor's fail-closed validation.
        has_named_refs = bool(
            rule.source_lists
            or rule.destination_lists
            or rule.source_port_lists
            or rule.destination_port_lists
        )
        candidate = replace(rule, enabled=True) if has_named_refs else rule
        resolve_local_firewall_config(FirewallConfig(rules=(candidate,)))
        self.draft = rule
        return rule

    def test_rule(self, _item: c_menu_item) -> onSelReturn:
        try:
            self._validate()
        except (FirewallConfigError, OSError) as exc:
            self._tested = False
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        self._tested = True
        return onSelReturn(ok=TXT_FW_EDITOR_TEST_OK)

    def save_rule(self, _item: c_menu_item) -> onSelReturn:
        try:
            rule = self._validate()
        except (FirewallConfigError, OSError) as exc:
            self._tested = False
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        if not _confirm_rule(rule, self.minMenuWidth):
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        self._tested = True
        self.result = rule
        return onSelReturn(endMenu=True)


class FirewallRulesMenu(c_menu):

    idleExitSafe = True
    ESC_is_quit = True
    minMenuWidth = 78

    def onShowMenu(self) -> None:
        try:
            cfg = load_config()
            standard_rules = [
                rule for rule in cfg.rules if rule.kind == "standard"
            ]
            bans = sum(1 for rule in cfg.rules if rule.kind == "vpn_ban")
            self.subTitle = c_menu_block_items([
                (TXT_FW_EDITOR_CONFIG, str(config_path(create_dir=False))),
                (TXT_FW_STANDARD_COUNT, str(len(standard_rules))),
                (TXT_FW_VPN_SERVER_COUNT, str(len(cfg.vpn_servers))),
                (TXT_FW_VPN_BAN_COUNT, str(bans)),
            ])
        except FirewallConfigError as exc:
            cfg = FirewallConfig()
            standard_rules = []
            self.subTitle = c_menu_block_items([
                (TXT_FW_EDITOR_CONFIG, str(config_path(create_dir=False))),
            ])
            self.msg = TXT_FW_FAIL.format(reason=str(exc))

        self.menu = [
            c_menu_title_label(TXT_FW_STANDARD_SECTION),
            c_menu_item(
                text_color(TXT_FW_STANDARD_ADD, en_color.BRIGHT_CYAN),
                "a",
                self.add_rule,
            ),
        ]
        if standard_rules:
            vpn_names = {server.server_id: server.name for server in cfg.vpn_servers}
            fields = {
                "state": TableField(TXT_FW_TABLE_STATE, on_done=color_rule_value),
                "name": TableField(TXT_FW_TABLE_RULE, max_width=16),
                "action": TableField(TXT_FW_TABLE_ACTION, on_done=color_rule_value),
                "direction": TableField(TXT_FW_TABLE_DIRECTION, on_done=color_rule_value),
                "protocol": TableField(TXT_FW_TABLE_PROTOCOL, on_done=color_rule_value),
                "source": TableField(TXT_FW_TABLE_SOURCE, max_width=17),
                "destination": TableField(TXT_FW_TABLE_DESTINATION, max_width=17),
                "vpn": TableField(TXT_FW_TABLE_VPN, max_width=10),
            }
            data = [_rule_row(rule, vpn_names) for rule in standard_rules]
            heading, *rows = render_table_rows(data, fields).rows
            self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_BLACK)))
            for idx, (rule, row) in enumerate(zip(standard_rules, rows, strict=True), 1):
                self.menu.append(c_menu_item(row, str(idx), self.rule_action, data=rule.rule_id))

        self.menu.extend([
            c_menu_title_label(TXT_FW_VPN_BAN_SECTION),
            c_menu_item(
                text_color(TXT_FW_VPN_EDIT, en_color.BRIGHT_CYAN),
                "v",
                VpnServersMenu(),
            ),
        ])

    def _load(self) -> FirewallConfig:
        return load_config()

    def _save(self, cfg: FirewallConfig) -> onSelReturn:
        try:
            path = save_config(cfg)
        except (OSError, FirewallConfigError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        sync_local_rules_best_effort()
        self.menuRecycle = True
        return onSelReturn(ok=TXT_FW_EDITOR_SAVED.format(path=path))

    def add_rule(self, selItem: c_menu_item) -> onSelReturn:
        try:
            cfg = self._load()
        except FirewallConfigError as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        rule = self._edit_standard(None)
        if rule is None:
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        try:
            return self._save(append_rule(cfg, rule))
        except FirewallConfigError as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

    def rule_action(self, selItem: c_menu_item) -> onSelReturn:
        rule_id = str(selItem.data or "")
        try:
            cfg = self._load()
            rule = next(
                item for item in cfg.rules
                if item.rule_id == rule_id and item.kind == "standard"
            )
        except (FirewallConfigError, StopIteration) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

        action = pick(
            TXT_FW_EDITOR_RULE_ACTION,
            [
                ("e", TXT_FW_EDITOR_EDIT, "edit"),
                ("t", TXT_FW_EDITOR_TOGGLE, "toggle"),
                ("d", TXT_FW_EDITOR_DELETE, "delete"),
            ],
            self.minMenuWidth,
            title=TXT_FW_STANDARD_FORM,
            context=_rule_context(rule),
        )
        if action is None:
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        if action == "delete":
            if not confirm(TXT_FW_EDITOR_DELETE_CONFIRM.format(
                name=rule.name or rule.rule_id
            )):
                return onSelReturn().errRet(TXT_FW_CANCELLED)
            try:
                return self._save(delete_rule(cfg, rule.rule_id))
            except FirewallConfigError as exc:
                return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        if action == "toggle":
            try:
                updated = replace(rule, enabled=not rule.enabled)
                if updated.enabled and (
                    updated.source_lists
                    or updated.destination_lists
                    or updated.source_port_lists
                    or updated.destination_port_lists
                ):
                    resolve_local_firewall_config(FirewallConfig(rules=(updated,)))
                return self._save(replace_rule(cfg, updated))
            except (FirewallConfigError, OSError) as exc:
                return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

        edited = self._edit_standard(rule)
        if edited is None:
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        try:
            return self._save(replace_rule(cfg, edited))
        except FirewallConfigError as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

    def _edit_standard(self, current: FirewallRule | None) -> FirewallRule | None:
        editor = FirewallRuleEditorMenu(
            current,
            minMenuWidth=self.minMenuWidth,
        )
        editor.run()
        return editor.result
