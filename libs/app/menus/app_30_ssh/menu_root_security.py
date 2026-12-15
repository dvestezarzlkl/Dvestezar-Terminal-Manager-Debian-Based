from math import ceil
from time import time

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, c_menu_title_label, onSelReturn
from libs.JBLibs.input import (
    anyKey, confirm, edit_ip_cidr_list, select, select_item,
)
from libs.JBLibs.session_ack import is_pending_acknowledged
from libs.JBLibs.term import clearRow, cls, en_color, savePos, sleep_ms, text_color
from libs.app.network_lists import (
    NetworkListError, NetworkLists, load as load_network_lists,
)
from libs.app.runtime_lock import runtime_operation
from libs.app.menu_network_lists import menu_network_lists, TXT_NETLIST_MENU, TXT_NETLIST_OK
from .security_policy import (
    RootSshPolicy, RootSshPolicyError, SshSecurityPaths, apply_root_policy,
    fallback_admins, load_policy, preflight, render_root_sshd, resolve_sources,
    save_policy, validate_effective,
)
from .ssh_menu import ssh_menu


class menu_root_security(ssh_menu):
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def _live_status(self, policy: RootSshPolicy) -> str:
        managed = SshSecurityPaths().managed_sshd
        if not managed.is_file():
            return TXT_ROOT_LIVE_NOT_MANAGED
        if not policy.enabled:
            return TXT_ROOT_LIVE_CONFIG_MISMATCH
        try:
            validate_effective(policy)
            return TXT_ROOT_LIVE_OK
        except RootSshPolicyError as exc:
            return TXT_ROOT_LIVE_ERROR.format(error=exc)

    def onShowMenu(self):
        try:
            policy = load_policy()
            sources = resolve_sources(policy)
            error = ""
        except RootSshPolicyError as exc:
            policy = RootSshPolicy()
            sources = ()
            error = str(exc)
        live = self._live_status(policy) if not error else TXT_ADMIN_UNKNOWN
        try:
            network_cfg = load_network_lists()
        except NetworkListError:
            network_cfg = NetworkLists({})
        selected_cidr_count = sum(
            len(network_cfg.lists.get(name, ()))
            for name in policy.source_lists
        )
        total_named_lists = len(network_cfg.lists)
        if error:
            apply_error = error
        elif not policy.enabled:
            apply_error = TXT_ROOT_NOT_ENABLED
        else:
            try:
                preflight(policy)
                apply_error = ""
            except RootSshPolicyError as exc:
                apply_error = str(exc)
        self._setAppHeader(
            TXT_ROOT_TITLE,
            "",
            c_menu_block_items([
                (TXT_ROOT_DESIRED, TXT_ADMIN_YES if policy.enabled else TXT_ADMIN_NO),
                (
                    TXT_ROOT_LIST_REFS,
                    TXT_ROOT_LIST_COUNT.format(
                        lists=len(policy.source_lists),
                        cidrs=selected_cidr_count,
                    ),
                ),
                (
                    TXT_ROOT_DIRECT,
                    TXT_ROOT_CIDR_COUNT.format(count=len(policy.sources)),
                ),
                (
                    TXT_ROOT_RESOLVED,
                    TXT_ROOT_CIDR_COUNT.format(count=len(sources)),
                ),
                (TXT_ROOT_LIVE, live),
                (TXT_ROOT_STATUS, error or TXT_NETLIST_OK),
            ]),
        )
        self.menu = [
            c_menu_title_label(TXT_ROOT_CONFIG_SECTION),
            c_menu_item(
                TXT_NETLIST_MENU,
                "lists",
                menu_network_lists(),
                atRight=TXT_ROOT_AVAILABLE_LIST_COUNT.format(
                    count=total_named_lists
                ),
            ),
            c_menu_item(
                TXT_ROOT_EDIT_LIST_REFS,
                "refs",
                self.edit_refs,
                atRight=TXT_ROOT_SELECTED_LIST_COUNT.format(
                    count=len(policy.source_lists)
                ),
            ),
            c_menu_item(
                TXT_ROOT_EDIT_DIRECT,
                "direct",
                self.edit_direct,
                atRight=TXT_ROOT_CIDR_COUNT.format(count=len(policy.sources)),
            ),
        ]
        if not policy.enabled:
            self.menu.append(c_menu_item(
                text_color(TXT_ROOT_ENABLE_DESIRED, en_color.GREEN),
                "enable",
                self.enable_desired,
            ))
        self.menu.extend([
            c_menu_title_label(TXT_ROOT_RUNTIME_SECTION),
            c_menu_item(TXT_ROOT_PREVIEW, "p", self.preview),
            c_menu_item(
                text_color(
                    TXT_ROOT_APPLY,
                    en_color.BRIGHT_BLACK if apply_error else en_color.BRIGHT_YELLOW,
                ),
                "a",
                self.apply,
                enabled=not bool(apply_error),
                atRight=(
                    TXT_ROOT_APPLY_BLOCKED.format(reason=apply_error)
                    if apply_error
                    else TXT_ROOT_APPLY_READY
                ),
            ),
        ])

    def edit_refs(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        try:
            policy = load_policy()
            lists = load_network_lists()
        except Exception as exc:
            return str(exc)

        selected = set(policy.source_lists)
        available = tuple(sorted(lists.lists))
        while True:
            items = [
                select_item(
                    TXT_ROOT_LIST_CHOICE.format(
                        mark="x" if name in selected else " ",
                        name=name,
                        count=len(lists.lists[name]),
                    ),
                    data=("toggle", name),
                )
                for name in available
            ]
            if items:
                items.append(None)
            items.extend([
                select_item(
                    TXT_ROOT_LIST_SAVE,
                    "s",
                    data=("save", None),
                ),
                select_item(
                    TXT_ROOT_LIST_CLEAR,
                    "c",
                    data=("clear", None),
                ),
            ])
            result = select(
                TXT_ROOT_LIST_SELECT_HELP,
                items,
                title=TXT_ROOT_EDIT_LIST_REFS,
                subTitle=c_menu_block_items([
                    (
                        TXT_ROOT_LIST_REFS,
                        TXT_ROOT_LIST_COUNT.format(
                            lists=len(selected),
                            cidrs=sum(
                                len(lists.lists.get(name, ()))
                                for name in selected
                            ),
                        ),
                    ),
                ]),
                processingText="",
            ).item
            if result is None:
                return None

            action, name = result.data
            if action == "toggle":
                if name in selected:
                    selected.remove(name)
                else:
                    selected.add(name)
                continue
            if action == "clear":
                selected.clear()
                continue
            if action == "save":
                candidate = RootSshPolicy(
                    policy.enabled,
                    tuple(name for name in available if name in selected),
                    policy.sources,
                )
                try:
                    resolve_sources(candidate)
                    save_policy(candidate)
                    return onSelReturn().okRet(TXT_ROOT_POLICY_SAVED)
                except RootSshPolicyError as exc:
                    return str(exc)

    def edit_direct(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        try:
            policy = load_policy()
        except RootSshPolicyError as exc:
            return str(exc)

        direct = edit_ip_cidr_list(
            policy.sources,
            title=TXT_ROOT_EDIT_DIRECT,
            allowEmpty=True,
        )
        if direct is None:
            return None
        try:
            candidate = RootSshPolicy(
                policy.enabled,
                policy.source_lists,
                direct,
            )
            resolve_sources(candidate)
            save_policy(candidate)
            return onSelReturn().okRet(TXT_ROOT_POLICY_SAVED)
        except RootSshPolicyError as exc:
            return str(exc)

    def enable_desired(self, selItem: c_menu_item) -> None | onSelReturn:
        try:
            policy = load_policy()
            candidate = RootSshPolicy(True, policy.source_lists, policy.sources)
            resolve_sources(candidate)
            if not confirm(TXT_ROOT_ENABLE_CONFIRM):
                return None
            save_policy(candidate)
            return onSelReturn().okRet(TXT_ROOT_POLICY_SAVED)
        except RootSshPolicyError as exc:
            return str(exc)

    def preview(self, selItem: c_menu_item) -> None:
        cls()
        try:
            policy = load_policy()
            print(render_root_sshd(policy))
            print()
            rescue = fallback_admins()
            print(TXT_ROOT_FALLBACK.format(users=", ".join(rescue) or TXT_ADMIN_NO))
            validate_effective(policy)
            print(TXT_ROOT_CURRENT_VALID)
        except RootSshPolicyError as exc:
            print(TXT_ROOT_PREVIEW_ERROR.format(error=exc))
        anyKey()

    def _acknowledge(self, token: str, expires_at: float) -> bool:
        initial = max(0, ceil(expires_at - time()))
        print(TXT_ROOT_ACK.format(token=token, seconds=initial))
        savePos()
        last = None
        path = SshSecurityPaths().pending_ack
        while True:
            if is_pending_acknowledged(token, path=path):
                clearRow(1)
                print(TXT_ROOT_ACK_RECEIVED)
                return True
            remaining = max(0, ceil(expires_at - time()))
            if remaining <= 0:
                clearRow(1)
                print(TXT_ROOT_ACK_TIMEOUT)
                return False
            if remaining != last:
                clearRow(1)
                print(TXT_ROOT_ACK_WAIT.format(seconds=remaining), end="", flush=True)
                last = remaining
            sleep_ms(100)

    def apply(self, selItem: c_menu_item) -> None | onSelReturn:
        try:
            policy = load_policy()
            if not policy.enabled:
                return TXT_ROOT_NOT_ENABLED
            sources = resolve_sources(policy)
            rescue = preflight(policy)
            cls()
            print(TXT_ROOT_APPLY_SUMMARY.format(
                sources=", ".join(sources),
                fallback=", ".join(rescue) or TXT_ADMIN_NO,
            ))
            if not confirm(TXT_ROOT_APPLY_CONFIRM):
                return None
            with runtime_operation("ssh.root.apply"):
                result = apply_root_policy(policy, acknowledge=self._acknowledge)
            if result.status == "APPLIED":
                return onSelReturn().okRet(TXT_ROOT_APPLIED)
            if result.status == "NO_CHANGE":
                return onSelReturn().okRet(TXT_ROOT_NO_CHANGE)
            return TXT_ROOT_ROLLED_BACK.format(backup=result.backup)
        except RootSshPolicyError as exc:
            return str(exc)
