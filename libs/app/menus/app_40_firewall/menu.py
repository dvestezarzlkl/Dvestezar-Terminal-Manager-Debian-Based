"""Firewall Manager UI: desired-state editor, preview and guarded manual UFW Apply."""
from __future__ import annotations

from math import ceil
from pathlib import Path
import re
import shlex
from textwrap import wrap
from time import time

from .lng.default import *
from libs.JBLibs.helper import loadLng, sleep_ms
loadLng()

from libs.app import cfg as app_cfg
from libs.app.runtime_lock import runtime_operation
from libs.app.policy_control import (
    PolicyControlError,
    clear_policy_decision,
    load_policy_decision,
    record_policy_rejection,
)

from libs.JBLibs.c_menu import (
    c_menu, c_menu_block_items, c_menu_item, c_menu_title_label, onSelReturn,
    printBlock,
)
from libs.JBLibs.input import (
    anyKey, confirm, get_input, select, select_item, selectFile,
    terminal, terminal_command, terminal_context,
)
from libs.JBLibs.term import (
    clearRow, en_color, savePos, text_color, text_remove_terminal_ASCII_ESC,
)

from libs.JBLibs.session_ack import (
    build_ssh_ack_commands, current_authenticated_user,
    current_session_info, ssh_ack_remote_command,
)
from .ack import is_pending_acknowledged
from .apply import (
    ApplyPaths,
    FirewallApplyError,
    add_native_ufw_rule,
    apply_local_config,
    delete_numbered_ufw_rule,
    diagnose_ufw_port,
    collect_live_firewall_rules,
    export_live_firewall_rules,
    disable_ufw,
    inspect_activation_ssh,
    list_numbered_ufw_rules,
    ufw_app_info,
    ufw_app_list,
    ufw_version,
)
from .compiler import (
    CandidateResult,
    CompiledFirewall,
    build_candidate,
    compile_firewall,
)
from .config import (
    FirewallConfig, FirewallConfigError, config_path,
    import_legacy, load_config, merge_config, save_config,
)
from .central_policy import (
    FirewallCentralPolicyError,
    load_central_apply_state,
    load_central_policy_update,
    mark_central_policy_applied,
    mark_central_policy_apply_failed,
)
from .composition import (
    FirewallCompositionError,
    compose_firewall_policy,
)
from .firewall_diff import firewall_candidate_diff
from .hub_provider import HUB_PROVIDER_KEY, hub_collect, inspect_ufw_service
from .hub_sync import (
    sync_central_policy_state_best_effort,
    sync_local_rules_best_effort,
)
from .menu_rules import FirewallRulesMenu
from .menu_node_red import NodeRedFirewallListMenu
from libs.app.menu_network_lists import network_lists_menu_item
from .effective_config import resolve_local_firewall_config
from .policy import FirewallPolicyError, inspect_before_rules
from .ufw_console import (
    UfwAddPort,
    UfwAddService,
    UfwConsoleError,
    build_ufw_add_args,
    parse_console_command,
)

_MENU_NAME_ = TXT_FW_MENU
_HUB_PROVIDER_KEY_ = HUB_PROVIDER_KEY
_BEFORE_RULES = Path("/etc/ufw/before.rules")
_BEFORE6_RULES = Path("/etc/ufw/before6.rules")


class menu(c_menu):

    idleExitSafe = True
    _VERSION_ = "0.16.7"
    ESC_is_quit = True
    minMenuWidth = 78

    def _apply_runtime_state(self) -> str:
        """Compare effective desired policy with the currently loaded UFW files."""
        try:
            local = resolve_local_firewall_config(load_config())
            central = load_central_policy_update()
            machine_id = str(
                getattr(getattr(app_cfg, "machineInfo", None), "machine_id", "")
                or ""
            )
            composed = compose_firewall_policy(
                local,
                central,
                machine_id=machine_id,
            )
            _, result4, result6 = self._build_preview_for_config(
                composed.config
            )
        except (
            OSError,
            UnicodeError,
            FirewallPolicyError,
            FirewallConfigError,
            FirewallCentralPolicyError,
            FirewallCompositionError,
        ):
            return text_color(
                TXT_FW_APPLY_STATE_ERROR,
                en_color.BRIGHT_RED,
                bold=True,
            )

        changed = result4.changed or bool(result6 and result6.changed)
        if changed:
            return text_color(
                TXT_FW_APPLY_STATE_PENDING,
                en_color.BRIGHT_YELLOW,
                bold=True,
            )
        return text_color(
            TXT_FW_APPLY_STATE_CURRENT,
            en_color.BRIGHT_GREEN,
        )

    def _management_items(self) -> list:
        return [
            c_menu_title_label(
                text_color(TXT_FW_SECTION_MANAGE, en_color.BRIGHT_CYAN)
            ),
            c_menu_item(
                text_color(TXT_FW_EDIT_RULES, en_color.BRIGHT_CYAN),
                "e",
                FirewallRulesMenu(),
            ),
            c_menu_item(
                text_color(TXT_FW_NODE_RED_PORTS, en_color.BRIGHT_CYAN),
                "n",
                NodeRedFirewallListMenu(),
            ),
            network_lists_menu_item(),
        ]

    def _activation_block_reason(self) -> str:
        try:
            local = resolve_local_firewall_config(load_config())
            central = load_central_policy_update()
            machine_id = str(
                getattr(getattr(app_cfg, "machineInfo", None), "machine_id", "")
                or ""
            )
            composed = compose_firewall_policy(local, central, machine_id=machine_id)
            inspect_activation_ssh(composed.config)
        except (
            OSError, UnicodeError, FirewallConfigError, FirewallPolicyError,
            FirewallCentralPolicyError, FirewallCompositionError, FirewallApplyError,
        ) as exc:
            return str(exc)
        return ""

    def onShowMenu(self) -> None:
        title = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        title.append((_MENU_NAME_, "c"))
        title.append("-")
        title.append((TXT_FW_VERSION, self._VERSION_))
        title.append((TXT_FW_FILE, str(_BEFORE_RULES)))
        if _BEFORE6_RULES.exists():
            title.append((TXT_FW_FILE6, str(_BEFORE6_RULES)))
        title.append((TXT_FW_LOCAL_CONFIG, str(config_path(create_dir=False))))
        try:
            central = load_central_policy_update()
            applied = load_central_apply_state()
            decision = load_policy_decision("firewall")
            if central is None:
                central_status = TXT_FW_CENTRAL_NONE
            elif decision is not None and decision.matches(
                central.policy_hash,
                central.policy_revision,
            ):
                central_status = TXT_FW_CENTRAL_REJECTED.format(
                    revision=central.policy_revision
                )
            elif (
                applied.applied_hash == central.policy_hash
                or (
                    not applied.applied_hash
                    and central.policy_revision == 0
                    and not central.rules
                    and not central.vpn_servers
                )
            ):
                central_status = TXT_FW_CENTRAL_APPLIED.format(
                    revision=central.policy_revision
                )
            else:
                central_status = TXT_FW_CENTRAL_PENDING.format(
                    revision=central.policy_revision
                )
            title.append((TXT_FW_CENTRAL_POLICY, central_status))
        except (FirewallCentralPolicyError, PolicyControlError) as exc:
            title.append((
                TXT_FW_CENTRAL_POLICY,
                TXT_FW_CENTRAL_ERROR.format(reason=str(exc)),
            ))
        self.title = title

        service = inspect_ufw_service()
        if not service.detected:
            self.menu = [
                c_menu_item(
                    text_color(TXT_FW_NOT_INSTALLED, en_color.BRIGHT_BLACK),
                    enabled=False,
                ),
            ]
            return
        if service.status == "inactive":
            reason = self._activation_block_reason()
            # atRight is a short status, not a diagnostic body. Keep dynamic
            # menu sizing, and put the reason in bounded informational rows.
            details = [
                c_menu_item(text_color(line, en_color.BRIGHT_YELLOW))
                for line in wrap(
                    TXT_FW_ACTIVATION_REASON.format(
                        reason=text_remove_terminal_ASCII_ESC(reason)
                    ),
                    width=68,
                    subsequent_indent="  ",
                )
            ] if reason else []
            self.menu = self._management_items() + [
                c_menu_title_label(TXT_FW_RUNTIME_SECTION),
                c_menu_item(
                    text_color(TXT_FW_ACTIVATE, en_color.BRIGHT_RED),
                    "a",
                    self.apply_rules,
                    enabled=not reason,
                    atRight=(
                        TXT_FW_ACTIVATION_BLOCKED
                        if reason else TXT_FW_ACTIVATION_READY
                    ),
                ),
                *details,
                c_menu_item(TXT_FW_PENDING_DETAIL, "v", self.preview_pending_changes),
                c_menu_title_label(TXT_FW_SECTION_INSPECT),
                c_menu_item(TXT_FW_INSPECT, "i", self.inspect_rules),
                c_menu_item(TXT_FW_STATUS, "s", self.inspect_status),
                c_menu_item(TXT_FW_LIVE_RULES, "f", self.inspect_live_rules),
                c_menu_item(TXT_FW_EXPORT_LIVE_RULES, "x", self.export_live_rules),
                c_menu_item(TXT_FW_PREVIEW, "p", self.preview_local_config),
                c_menu_item(TXT_FW_COMPOSE_PREVIEW, "c", self.preview_composed_policy),
                c_menu_title_label(TXT_FW_SECTION_IMPORT),
                c_menu_item(TXT_FW_IMPORT_LEGACY, "l", self.import_legacy_config),
            ]
            return
        if service.status != "active":
            self.menu = [
                c_menu_item(
                    text_color(TXT_FW_UNKNOWN_STATUS, en_color.BRIGHT_RED),
                    enabled=False,
                ),
            ]
            return

        self.menu = self._management_items() + [
            c_menu_title_label(
                text_color(TXT_FW_RUNTIME_SECTION, en_color.BRIGHT_YELLOW)
            ),
            c_menu_item(
                text_color(TXT_FW_APPLY, en_color.BRIGHT_YELLOW),
                "a",
                self.apply_rules,
                atRight=self._apply_runtime_state(),
            ),
            c_menu_item(
                text_color(TXT_FW_PENDING_DETAIL, en_color.BRIGHT_CYAN),
                "v",
                self.preview_pending_changes,
            ),
            c_menu_item(
                text_color(TXT_FW_CENTRAL_REJECT, en_color.BRIGHT_RED),
                "r",
                self.reject_central_policy,
            ),
            c_menu_item(
                text_color(TXT_FW_DISABLE, en_color.BRIGHT_RED),
                "d",
                self.disable_runtime,
            ),
            c_menu_item(
                text_color(TXT_FW_NATIVE_RULES, en_color.BRIGHT_CYAN),
                "u",
                self.manage_native_ufw_rules,
            ),
            c_menu_title_label(TXT_FW_SECTION_INSPECT),
            c_menu_item(TXT_FW_INSPECT, "i", self.inspect_rules),
            c_menu_item(TXT_FW_STATUS, "s", self.inspect_status),
            c_menu_item(TXT_FW_LIVE_RULES, "f", self.inspect_live_rules),
            c_menu_item(TXT_FW_EXPORT_LIVE_RULES, "x", self.export_live_rules),
            c_menu_item(TXT_FW_PREVIEW, "p", self.preview_local_config),
            c_menu_item(
                text_color(TXT_FW_COMPOSE_PREVIEW, en_color.BRIGHT_CYAN),
                "c",
                self.preview_composed_policy,
            ),
            c_menu_title_label(TXT_FW_SECTION_IMPORT),
            c_menu_item(TXT_FW_IMPORT_LEGACY, "l", self.import_legacy_config),
        ]

    def _acknowledge_live_apply(self, token: str, expires_at: float) -> bool:
        initial_seconds = max(0, ceil(expires_at - time()))
        username = current_authenticated_user()
        args = ("sys_apps", "ufw", token)
        print(TXT_FW_APPLY_ACK.format(
            ack_command=ssh_ack_remote_command(username or "root", args),
            seconds=initial_seconds,
        ))
        commands = build_ssh_ack_commands(
            username, args, session=current_session_info(),
        ) if username else ()
        if commands:
            print(TXT_FW_APPLY_ACK_COMMANDS)
            for label, command in commands:
                print(f"    {label}: {command}")
            print()
        last_remaining: int | None = None
        savePos()
        while True:
            if is_pending_acknowledged(
                token,
                path=ApplyPaths().pending_ack,
            ):
                clearRow(1)
                print(TXT_FW_APPLY_ACK_RECEIVED)
                return True

            remaining = max(0, ceil(expires_at - time()))
            if remaining <= 0:
                clearRow(1)
                print(TXT_FW_APPLY_ACK_TIMEOUT)
                return False

            if remaining != last_remaining:
                clearRow(1)
                print(
                    TXT_FW_APPLY_ACK_WAIT.format(seconds=remaining),
                    end="",
                    flush=True,
                )
                last_remaining = remaining
            sleep_ms(100)

    def _build_preview_for_config(
        self,
        cfg: FirewallConfig,
    ) -> tuple[
        CompiledFirewall,
        CandidateResult,
        CandidateResult | None,
    ]:
        compiled = compile_firewall(cfg)
        result4 = build_candidate(
            _BEFORE_RULES.read_text(encoding="utf-8"),
            compiled.ipv4,
            allow_openvpn=True,
        )
        result6: CandidateResult | None = None
        if _BEFORE6_RULES.is_file():
            result6 = build_candidate(
                _BEFORE6_RULES.read_text(encoding="utf-8"),
                compiled.ipv6,
                allow_openvpn=False,
            )
        elif compiled.explicit_ipv6:
            raise FirewallPolicyError(
                "IPv6 rule exists but before6.rules is unavailable."
            )
        return compiled, result4, result6

    def _build_preview(
        self,
    ) -> tuple[
        FirewallConfig,
        CompiledFirewall,
        CandidateResult,
        CandidateResult | None,
    ]:
        cfg = load_config()
        effective = resolve_local_firewall_config(cfg)
        compiled, result4, result6 = self._build_preview_for_config(effective)
        return cfg, compiled, result4, result6

    def _print_preview(
        self,
        compiled: CompiledFirewall,
        result4: CandidateResult,
        result6: CandidateResult | None,
    ) -> None:
        print(TXT_FW_PREVIEW_FAMILY.format(
            family="IPv4",
            status="CHANGED" if result4.changed else "NO_CHANGE",
            current=result4.current_rules,
            desired=result4.desired_rules,
        ))
        if result6 is not None:
            print(TXT_FW_PREVIEW_FAMILY.format(
                family="IPv6",
                status="CHANGED" if result6.changed else "NO_CHANGE",
                current=result6.current_rules,
                desired=result6.desired_rules,
            ))
        if compiled.expired_bans:
            print(TXT_FW_PREVIEW_EXPIRED.format(count=compiled.expired_bans))
        if compiled.next_expiry:
            print(TXT_FW_NEXT_EXPIRY.format(
                day=compiled.next_expiry.isoformat()
            ))
        print(TXT_FW_PREVIEW_SAFE)

    @staticmethod
    def _compose_source_label(source) -> str:
        return {
            "host_local": TXT_FW_COMPOSE_SOURCE_LOCAL,
            "central_host": TXT_FW_COMPOSE_SOURCE_HOST,
            "central_group": TXT_FW_COMPOSE_SOURCE_GROUP,
            "central_all": TXT_FW_COMPOSE_SOURCE_ALL,
        }.get(source.key, source.key)

    def preview_composed_policy(self, selItem: c_menu_item) -> onSelReturn:
        """Preview central + host-local effective desired state without Apply."""
        try:
            local = resolve_local_firewall_config(load_config())
            central = load_central_policy_update()
            machine_id = str(
                getattr(getattr(app_cfg, "machineInfo", None), "machine_id", "")
                or ""
            )
            composed = compose_firewall_policy(
                local,
                central,
                machine_id=machine_id,
            )
            compiled, result4, result6 = self._build_preview_for_config(
                composed.config
            )
        except (
            OSError,
            UnicodeError,
            FirewallPolicyError,
            FirewallConfigError,
            FirewallCentralPolicyError,
            FirewallCompositionError,
        ) as exc:
            return onSelReturn().errRet(
                TXT_FW_COMPOSE_FAIL.format(reason=str(exc))
            )

        block = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
        block.append((TXT_FW_COMPOSE_TITLE, "c"))
        block.append("-")
        block.append((
            TXT_FW_COMPOSE_SOURCE_LOCAL,
            str(composed.rule_count("host_local")),
        ))
        block.append((
            TXT_FW_COMPOSE_SOURCE_HOST,
            str(composed.rule_count("central_host")),
        ))
        block.append((
            TXT_FW_COMPOSE_SOURCE_GROUP,
            str(composed.rule_count("central_group")),
        ))
        block.append((
            TXT_FW_COMPOSE_SOURCE_ALL,
            str(composed.rule_count("central_all")),
        ))
        if central is None:
            block.append("-")
            block.append(TXT_FW_COMPOSE_NO_CENTRAL)
        else:
            block.append((
                TXT_FW_COMPOSE_GENERATED,
                composed.central_generated_at,
            ))
            block.append((
                TXT_FW_COMPOSE_GROUP,
                ", ".join(str(group_id) for group_id in composed.central_group_ids) or "-",
            ))

        block.append("-")
        if not composed.config.rules:
            block.append(TXT_FW_COMPOSE_NO_RULES)
        else:
            for index, (rule, source) in enumerate(
                zip(composed.config.rules, composed.rule_sources),
                start=1,
            ):
                state = "ON" if rule.enabled else "OFF"
                label = self._compose_source_label(source)
                name = rule.name or rule.rule_id[:8]
                block.append((
                    f"{index:>2} [{label}]",
                    f"{state} {rule.direction.upper()} "
                    f"{rule.action.upper()} {rule.protocol.upper()} {name}",
                ))

        printBlock(
            block,
            c_menu_block_items(),
            eof=True,
            min_width=self.minMenuWidth,
        )
        self._print_preview(compiled, result4, result6)
        print(TXT_FW_COMPOSE_SAFE)
        anyKey()
        return onSelReturn()

    def _print_pending_diff(
        self,
        result4: CandidateResult,
        result6: CandidateResult | None,
    ) -> None:
        print(TXT_FW_DIFF_TITLE)
        families = [("IPv4", firewall_candidate_diff(result4))]
        if result6 is not None:
            families.append(("IPv6", firewall_candidate_diff(result6)))

        for family, diff in families:
            print(TXT_FW_DIFF_FAMILY.format(
                family=family,
                count=diff.total_changes,
            ))
            if not diff.entries:
                print(TXT_FW_DIFF_NONE)
                continue
            for entry in diff.entries:
                color = (
                    en_color.BRIGHT_GREEN
                    if entry.operation == "add"
                    else en_color.BRIGHT_RED
                )
                print(text_color(
                    f"{entry.marker} {entry.value}",
                    color=color,
                ))
            if diff.truncated:
                print(TXT_FW_DIFF_TRUNCATED.format(
                    shown=len(diff.entries),
                    total=diff.total_changes,
                ))

    def preview_pending_changes(self, selItem: c_menu_item) -> onSelReturn:
        del selItem
        try:
            local = resolve_local_firewall_config(load_config())
            central = load_central_policy_update()
            machine_id = str(
                getattr(getattr(app_cfg, "machineInfo", None), "machine_id", "")
                or ""
            )
            composed = compose_firewall_policy(
                local,
                central,
                machine_id=machine_id,
            )
            compiled, result4, result6 = self._build_preview_for_config(
                composed.config
            )
            self._print_preview(compiled, result4, result6)
            self._print_pending_diff(result4, result6)
            print(TXT_FW_DIFF_SAFE)
            anyKey()
            return onSelReturn()
        except (
            OSError,
            UnicodeError,
            FirewallPolicyError,
            FirewallConfigError,
            FirewallCentralPolicyError,
            FirewallCompositionError,
        ) as exc:
            return onSelReturn().errRet(
                TXT_FW_COMPOSE_FAIL.format(reason=str(exc))
            )

    def reject_central_policy(self, selItem: c_menu_item) -> onSelReturn:
        del selItem
        try:
            central = load_central_policy_update()
            if central is None:
                return onSelReturn().errRet(TXT_FW_CENTRAL_REJECT_NONE)
            applied = load_central_apply_state()
            if applied.applied_hash == central.policy_hash:
                return onSelReturn().errRet(TXT_FW_CENTRAL_REJECT_APPLIED)

            current = load_policy_decision("firewall")
            if current is not None and current.matches(
                central.policy_hash,
                central.policy_revision,
            ):
                return onSelReturn(ok=TXT_FW_CENTRAL_ALREADY_REJECTED.format(
                    revision=central.policy_revision
                ))

            reason = get_input(
                TXT_FW_CENTRAL_REJECT_REASON,
                titleNote=TXT_FW_CENTRAL_REJECT_NOTE.format(
                    revision=central.policy_revision
                ),
                clearScreen=True,
            )
            if reason is None:
                return onSelReturn().errRet(TXT_FW_CANCELLED)
            record_policy_rejection(
                "firewall",
                central.policy_hash,
                central.policy_revision,
                reason,
            )
            sync_central_policy_state_best_effort()
            self.menuRecycle = True
            return onSelReturn(ok=TXT_FW_CENTRAL_REJECTED_OK.format(
                revision=central.policy_revision
            ))
        except (
            FirewallCentralPolicyError,
            PolicyControlError,
            OSError,
        ) as exc:
            return onSelReturn().errRet(
                TXT_FW_COMPOSE_FAIL.format(reason=str(exc))
            )

    def _record_central_apply_result(
        self,
        central,
        *,
        success: bool,
        error: str = "",
        rolled_back: bool = False,
    ) -> str:
        if central is None:
            return ""
        try:
            if success:
                mark_central_policy_applied(central)
                clear_policy_decision("firewall")
            else:
                mark_central_policy_apply_failed(
                    central,
                    error,
                    rolled_back=rolled_back,
                )
            sync_central_policy_state_best_effort()
            return ""
        except (FirewallCentralPolicyError, PolicyControlError, OSError) as exc:
            return str(exc)

    def apply_rules(self, selItem: c_menu_item) -> onSelReturn:
        service = inspect_ufw_service()
        if not service.detected or service.status not in {"active", "inactive"}:
            return onSelReturn().errRet(TXT_FW_APPLY_UNSAFE_STATUS)

        central = None
        try:
            local_cfg = load_config()
            resolved_local_cfg = resolve_local_firewall_config(local_cfg)
            central = load_central_policy_update()
            machine_id = str(
                getattr(getattr(app_cfg, "machineInfo", None), "machine_id", "")
                or ""
            )
            composed = compose_firewall_policy(
                resolved_local_cfg,
                central,
                machine_id=machine_id,
            )
            compiled, result4, result6 = self._build_preview_for_config(
                composed.config
            )
            if service.status == "inactive":
                inspect_activation_ssh(composed.config)
        except (
            OSError,
            UnicodeError,
            FirewallPolicyError,
            FirewallConfigError,
            FirewallCentralPolicyError,
            FirewallCompositionError,
            FirewallApplyError,
        ) as exc:
            return onSelReturn().errRet(TXT_FW_APPLY_FAIL.format(reason=str(exc)))

        # The operator always sees the exact effective local + cached central
        # candidate and semantic +/- diff before any guarded runtime mutation.
        self._print_preview(compiled, result4, result6)
        self._print_pending_diff(result4, result6)

        changed = result4.changed or bool(result6 and result6.changed)
        if service.status == "active" and not changed:
            state_error = self._record_central_apply_result(
                central,
                success=True,
            )
            self.menuRecycle = True
            if state_error:
                return onSelReturn(ok=TXT_FW_APPLY_NO_CHANGE_STATE_WARN.format(
                    reason=state_error
                ))
            return onSelReturn(ok=TXT_FW_APPLY_NO_CHANGE)

        confirm_text = (
            TXT_FW_ACTIVATE_CONFIRM
            if service.status == "inactive"
            else TXT_FW_APPLY_CONFIRM
        )
        if not confirm(confirm_text, minMessageWidth=self.minMenuWidth):
            return onSelReturn().errRet(TXT_FW_CANCELLED)

        try:
            # Both sources the operator confirmed must still be identical.
            if load_config() != local_cfg:
                return onSelReturn().errRet(TXT_FW_APPLY_CONFIG_CHANGED)
            if resolve_local_firewall_config(local_cfg) != resolved_local_cfg:
                return onSelReturn().errRet(TXT_FW_APPLY_NODE_RED_CHANGED)
            current_central = load_central_policy_update()
            current_identity = (
                (current_central.policy_hash, current_central.policy_revision)
                if current_central is not None else ("", 0)
            )
            preview_identity = (
                (central.policy_hash, central.policy_revision)
                if central is not None else ("", 0)
            )
            if current_identity != preview_identity:
                return onSelReturn().errRet(TXT_FW_APPLY_CENTRAL_CHANGED)

            with runtime_operation("firewall.apply"):
                result = apply_local_config(
                    composed.config,
                    acknowledge=self._acknowledge_live_apply,
                )
        except (
            OSError,
            FirewallConfigError,
            FirewallPolicyError,
            FirewallApplyError,
            FirewallCentralPolicyError,
        ) as exc:
            self._record_central_apply_result(
                central,
                success=False,
                error=str(exc),
            )
            return onSelReturn().errRet(TXT_FW_APPLY_FAIL.format(reason=str(exc)))

        self.menuRecycle = True
        if result.status == "ROLLED_BACK":
            self._record_central_apply_result(
                central,
                success=False,
                error="Guarded Apply was rolled back.",
                rolled_back=True,
            )
            return onSelReturn(ok=TXT_FW_APPLY_ROLLED_BACK.format(
                backup=result.backup_dir
            ))

        state_error = self._record_central_apply_result(
            central,
            success=result.status in {"APPLIED", "NO_CHANGE"},
        )
        if state_error:
            return onSelReturn(ok=TXT_FW_APPLY_OK_STATE_WARN.format(
                backup=result.backup_dir or "-",
                reason=state_error,
            ))
        if result.status == "NO_CHANGE":
            return onSelReturn(ok=TXT_FW_APPLY_NO_CHANGE)
        return onSelReturn(ok=TXT_FW_APPLY_OK.format(
            backup=result.backup_dir
        ))

    def disable_runtime(self, selItem: c_menu_item) -> onSelReturn:
        if not confirm(TXT_FW_DISABLE_CONFIRM, minMessageWidth=self.minMenuWidth):
            return onSelReturn().errRet(TXT_FW_CANCELLED)
        try:
            disable_ufw()
        except FirewallApplyError as exc:
            return onSelReturn().errRet(TXT_FW_APPLY_FAIL.format(reason=str(exc)))
        self.menuRecycle = True
        return onSelReturn(ok=TXT_FW_DISABLE_OK)

    @staticmethod
    def _format_native_rules(rules) -> str:
        if not rules:
            return TXT_FW_NATIVE_RULES_EMPTY
        return "\n".join(
            f"[{rule.number:>2}] {rule.text}" for rule in rules
        )

    @staticmethod
    def _format_port_diagnostics(diag) -> str:
        specs = ", ".join(
            (
                f"{spec.start}/{spec.protocol}"
                if spec.start == spec.end
                else f"{spec.start}:{spec.end}/{spec.protocol}"
            )
            for spec in diag.specs
        ) or "-"
        lines = [
            TXT_FW_CONSOLE_DIAG_QUERY.format(query=diag.query),
            TXT_FW_CONSOLE_DIAG_PORTS.format(ports=specs),
        ]
        if diag.profile_info:
            lines.extend(("", TXT_FW_CONSOLE_DIAG_PROFILE, diag.profile_info))
        lines.extend(("", TXT_FW_CONSOLE_DIAG_LISTEN))
        lines.extend(diag.listeners or ("-",))
        lines.extend(("", TXT_FW_CONSOLE_DIAG_NATIVE))
        lines.extend(
            (f"[{rule.number}] {rule.text}" for rule in diag.native_rules)
            if diag.native_rules else ("-",)
        )
        lines.extend(("", TXT_FW_CONSOLE_DIAG_IPV4))
        lines.extend(diag.ipv4_rules or ("-",))
        lines.extend(("", TXT_FW_CONSOLE_DIAG_IPV6))
        lines.extend(diag.ipv6_rules or ("-",))
        return "\n".join(lines)

    def _native_console_help(self, ctx: terminal_context, args: str):
        block = c_menu_block_items()
        for line in TXT_FW_CONSOLE_MUTATING_HELP:
            block.append(line)
        block.append("-")
        for item in ctx.help():
            block.append(item)
        return block

    def _native_console_services(self, ctx: terminal_context, args: str) -> str:
        if args:
            return TXT_FW_CONSOLE_ERROR.format(
                reason=f"Usage: {ctx.fnPrefix}srv"
            )
        try:
            return ufw_app_list() or TXT_FW_CONSOLE_EMPTY_OUTPUT
        except FirewallApplyError as exc:
            return TXT_FW_NATIVE_RULES_FAIL.format(reason=str(exc))

    def _native_console_info(self, ctx: terminal_context, args: str) -> str:
        if not args:
            return TXT_FW_CONSOLE_ERROR.format(
                reason=f"Usage: {ctx.fnPrefix}info <profile>"
            )
        try:
            return ufw_app_info(args) or TXT_FW_CONSOLE_EMPTY_OUTPUT
        except FirewallApplyError as exc:
            return TXT_FW_NATIVE_RULES_FAIL.format(reason=str(exc))

    def _native_console_version(self, ctx: terminal_context, args: str) -> str:
        if args:
            return TXT_FW_CONSOLE_ERROR.format(
                reason=f"Usage: {ctx.fnPrefix}ver"
            )
        return TXT_FW_CONSOLE_VERSION.format(
            sysapps=app_cfg.VERSION,
            firewall=self._VERSION_,
            ufw=ufw_version() or "-",
        )

    def _native_console_list(self, ctx: terminal_context, args: str) -> str:
        if args:
            return TXT_FW_CONSOLE_ERROR.format(
                reason=f"Usage: {ctx.fnPrefix}list"
            )
        # The dynamic header performs the authoritative read-back on every
        # terminal redraw. Returning only a status avoids duplicating the same
        # numbered rules in the command-result area.
        return TXT_FW_CONSOLE_LIST_REFRESHED

    def _native_console_list_port(self, ctx: terminal_context, args: str) -> str:
        if not args:
            return TXT_FW_CONSOLE_ERROR.format(
                reason=f"Usage: {ctx.fnPrefix}list p <port|profile>"
            )
        try:
            return self._format_port_diagnostics(diagnose_ufw_port(args))
        except (FirewallApplyError, UfwConsoleError) as exc:
            return TXT_FW_NATIVE_RULES_FAIL.format(reason=str(exc))

    def _native_console_commands(self) -> dict[str, terminal_command]:
        return {
            "help": terminal_command(
                self._native_console_help,
                TXT_FW_CONSOLE_HELP_HELP,
            ),
            "srv": terminal_command(
                self._native_console_services,
                TXT_FW_CONSOLE_HELP_SRV,
            ),
            "info": terminal_command(
                self._native_console_info,
                TXT_FW_CONSOLE_HELP_INFO,
            ),
            "ver": terminal_command(
                self._native_console_version,
                TXT_FW_CONSOLE_HELP_VER,
            ),
            "list": terminal_command(
                self._native_console_list,
                TXT_FW_CONSOLE_HELP_LIST,
            ),
            "list p": terminal_command(
                self._native_console_list_port,
                TXT_FW_CONSOLE_HELP_LIST_PORT,
            ),
        }

    def manage_native_ufw_rules(self, selItem: c_menu_item) -> onSelReturn:
        state = {
            "message": TXT_FW_NATIVE_CONSOLE_READY,
            "rules": (),
        }

        def render_header(ctx: terminal_context):
            block = c_menu_block_items(blockColor=en_color.BRIGHT_CYAN)
            block.append((
                TXT_FW_LIVE_TERMINAL_TITLE.format(version=self._VERSION_),
                "c",
            ))
            block.append("-")
            block.append((TXT_FW_NATIVE_RULES_TITLE, "c"))
            block.append("-")
            try:
                state["rules"] = list_numbered_ufw_rules()
                if state["rules"]:
                    for rule in state["rules"]:
                        block.append((f"[{rule.number:>2}]", rule.text))
                else:
                    block.append(TXT_FW_NATIVE_RULES_EMPTY)
            except FirewallApplyError as exc:
                state["rules"] = ()
                block.append(
                    TXT_FW_NATIVE_RULES_FAIL.format(reason=str(exc))
                )
            return block

        def render_footer(ctx: terminal_context):
            return state["message"]

        commands = self._native_console_commands()
        while True:
            raw = terminal(
                header=render_header,
                title=None,
                footer=render_footer,
                defaultExit="q",
                fnPrefix=":",
                commands=commands,
                context=self,
                historyKey="firewall-native-ufw",
                historyLength=100,
                maxLen=512,
                minMessageWidth=self.minMenuWidth,
            )
            if raw is None:
                return onSelReturn()

            rules = state["rules"]
            if not rules:
                state["message"] = TXT_FW_NATIVE_RULES_FAIL.format(
                    reason=TXT_FW_NATIVE_RULES_EMPTY
                )
                continue

            try:
                command = parse_console_command(raw)
            except UfwConsoleError as exc:
                state["message"] = TXT_FW_CONSOLE_ERROR.format(reason=str(exc))
                continue

            try:
                if command.kind == "delete":
                    number = int(command.value)
                    rule = next(
                        (item for item in rules if item.number == number),
                        None,
                    )
                    if rule is None:
                        state["message"] = TXT_FW_CONSOLE_RULE_NOT_FOUND.format(
                            number=number
                        )
                        continue
                    if not confirm(
                        TXT_FW_NATIVE_RULE_DELETE_CONFIRM.format(
                            number=rule.number,
                            rule=rule.text,
                        ),
                        minMessageWidth=self.minMenuWidth,
                    ):
                        state["message"] = TXT_FW_CANCELLED
                        continue
                    delete_result = delete_numbered_ufw_rule(
                        rule,
                        snapshot=rules,
                        acknowledge=self._acknowledge_live_apply,
                    )
                    self.menuRecycle = True
                    if delete_result.status == "ROLLED_BACK":
                        state["message"] = TXT_FW_NATIVE_RULE_DELETE_ROLLED_BACK.format(
                            backup=delete_result.backup_dir
                        )
                    else:
                        state["message"] = TXT_FW_NATIVE_RULE_DELETED.format(
                            rule=rule.text
                        )
                    continue

                if command.kind in {"add-port", "add-service"}:
                    spec = command.value
                    args = build_ufw_add_args(spec)
                    if isinstance(spec, UfwAddPort):
                        summary = TXT_FW_CONSOLE_ADD_PORT_SUMMARY.format(
                            port=spec.port,
                            proto=spec.protocol,
                            source=spec.source or "*",
                            destination=spec.destination or "*",
                        )
                    elif isinstance(spec, UfwAddService):
                        summary = TXT_FW_CONSOLE_ADD_SERVICE_SUMMARY.format(
                            profile=spec.profile,
                        )
                    else:
                        raise UfwConsoleError("Unsupported add command.")

                    preview = shlex.join(["ufw", *args])
                    if not confirm(
                        TXT_FW_CONSOLE_ADD_CONFIRM.format(
                            summary=summary,
                            command=preview,
                        ),
                        minMessageWidth=self.minMenuWidth,
                    ):
                        state["message"] = TXT_FW_CANCELLED
                        continue
                    add_result = add_native_ufw_rule(spec)
                    self.menuRecycle = True
                    if add_result.status == "NO_CHANGE":
                        state["message"] = TXT_FW_CONSOLE_ADD_NO_CHANGE.format(
                            output=add_result.output or "-",
                        )
                    else:
                        state["message"] = TXT_FW_CONSOLE_ADD_OK.format(
                            output=add_result.output or "-",
                        )
                    continue

                state["message"] = TXT_FW_CONSOLE_ERROR.format(
                    reason="Unknown command."
                )
            except (FirewallApplyError, UfwConsoleError) as exc:
                state["message"] = TXT_FW_NATIVE_RULES_FAIL.format(reason=str(exc))

    def import_legacy_config(self, selItem: c_menu_item) -> onSelReturn:
        """Import one legacy VPN policy; merge with an existing v2 config."""
        start = Path("/etc/jb_sys_apps")
        if not start.is_dir():
            start = Path("/etc")
        selected = selectFile(
            str(start),
            message=TXT_FW_IMPORT_PICK,
            minMenuWidth=self.minMenuWidth,
            filterList=re.compile(r".*\.(?:json|jsonc|js)$", re.IGNORECASE),
        )
        if selected is None:
            return onSelReturn().errRet(TXT_FW_CANCELLED)

        try:
            current_rules = _BEFORE_RULES.read_text(encoding="utf-8")
            inspection = inspect_before_rules(current_rules)
            target = config_path(create_dir=False)
            existing = load_config(target) if target.is_file() else FirewallConfig()
            has_existing = bool(existing.rules or existing.vpn_servers)
            if has_existing and not confirm(TXT_FW_IMPORT_MERGE):
                return onSelReturn().errRet(TXT_FW_CANCELLED)

            imported = import_legacy(
                selected,
                None if has_existing else inspection,
            )
            result = merge_config(existing, imported) if has_existing else imported
            saved = save_config(result)
            sync_local_rules_best_effort()
        except (OSError, UnicodeError, FirewallPolicyError, FirewallConfigError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

        self.menuRecycle = True
        return onSelReturn(
            ok=TXT_FW_IMPORT_OK.format(
                path=saved,
                count=len(imported.rules),
            )
        )

    def preview_local_config(self, selItem: c_menu_item) -> onSelReturn:
        """Compare local desired state with the exact candidates Apply would use."""
        try:
            _, compiled, result4, result6 = self._build_preview()
        except (OSError, UnicodeError, FirewallPolicyError, FirewallConfigError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

        self._print_preview(compiled, result4, result6)
        anyKey()
        return onSelReturn(ok=TXT_FW_PREVIEW_DONE)

    def inspect_live_rules(self, selItem: c_menu_item) -> onSelReturn:
        snapshot = collect_live_firewall_rules()
        print(text_remove_terminal_ASCII_ESC(snapshot.text))
        anyKey()
        if snapshot.errors:
            return onSelReturn().errRet(TXT_FW_LIVE_RULES_PARTIAL.format(
                sources=", ".join(snapshot.errors),
            ))
        return onSelReturn().okRet(TXT_FW_LIVE_RULES_DONE)

    def export_live_rules(self, selItem: c_menu_item) -> onSelReturn:
        try:
            snapshot = collect_live_firewall_rules()
            path = export_live_firewall_rules(snapshot)
        except FirewallApplyError as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))
        if snapshot.errors:
            return onSelReturn().errRet(TXT_FW_EXPORT_PARTIAL.format(
                path=path, sources=", ".join(snapshot.errors),
            ))
        return onSelReturn().okRet(TXT_FW_EXPORT_DONE.format(path=path))

    def inspect_status(self, selItem: c_menu_item) -> onSelReturn:
        status = inspect_ufw_service()
        detail = status.status if status.detected else TXT_FW_UNAVAILABLE
        if not status.detected:
            return onSelReturn(ok=text_color(
                f"{TXT_FW_SERVICE}: {TXT_FW_NOT_INSTALLED}",
                en_color.BRIGHT_BLACK,
            ))
        color = (
            en_color.BRIGHT_GREEN
            if status.status == "active"
            else en_color.BRIGHT_RED
        )
        return onSelReturn(ok=text_color(
            f"{TXT_FW_SERVICE}: {detail} {status.version}",
            color,
        ))

    def inspect_rules(self, selItem: c_menu_item) -> onSelReturn:
        try:
            inspection = inspect_before_rules(
                _BEFORE_RULES.read_text(encoding="utf-8")
            )
        except (OSError, UnicodeError, FirewallPolicyError) as exc:
            return onSelReturn().errRet(TXT_FW_FAIL.format(reason=str(exc)))

        if inspection.openvpn:
            print(
                f"{TXT_FW_OPENVPN}: {TXT_FW_PRESENT} "
                f"({len(inspection.openvpn)} {TXT_FW_BLOCK_COUNT})"
            )
            for block in inspection.openvpn:
                print(
                    f"  {block.label}: "
                    f"{len(block.rules)} {TXT_FW_RULE_COUNT}"
                )
        else:
            print(f"{TXT_FW_OPENVPN}: {TXT_FW_ABSENT}")

        block = inspection.hard_sources
        print(
            f"{TXT_FW_HARD_SOURCES}: {TXT_FW_PRESENT} "
            f"({len(block.rules)} {TXT_FW_RULE_COUNT})"
            if block is not None
            else f"{TXT_FW_HARD_SOURCES}: {TXT_FW_ABSENT}"
        )

        standard = inspection.standard
        print(
            f"{TXT_FW_STANDARD_BLOCK}: {TXT_FW_PRESENT} "
            f"({len(standard.rules)} {TXT_FW_RULE_COUNT})"
            if standard is not None
            else f"{TXT_FW_STANDARD_BLOCK}: {TXT_FW_ABSENT}"
        )

        print(TXT_FW_INSPECT_DONE)
        anyKey()
        return onSelReturn(ok=TXT_FW_INSPECT_DONE)
