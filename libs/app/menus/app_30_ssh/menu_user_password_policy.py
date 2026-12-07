from __future__ import annotations

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey, confirm, edit_ip_cidr_list, select, select_item
from libs.JBLibs.term import cls, en_color, text_color
from libs.app.network_lists import NetworkListError, NetworkLists, load as load_network_lists
from libs.app.runtime_lock import runtime_operation
from .menu_network_lists import menu_network_lists
from .ssh_menu import ssh_menu
from .totp_manager import user_enabled as totp_user_enabled
from .user_password_policy import (
    MODE_DISABLED,
    MODE_INHERIT,
    MODE_SOURCES,
    UserPasswordPolicy,
    UserPasswordPolicyError,
    apply_policy,
    live_status,
    load_policy,
    render_sshd,
    resolve_sources,
    save_policy,
)


class menu_user_password_policy(ssh_menu):
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def _user(self) -> str:
        return self._mData.selectedUser.userName

    @staticmethod
    def _mode_label(mode: str) -> str:
        return {
            MODE_INHERIT: TXT_USER_AUTH_MODE_INHERIT,
            MODE_DISABLED: TXT_USER_AUTH_MODE_DISABLED,
            MODE_SOURCES: TXT_USER_AUTH_MODE_SOURCES,
        }.get(mode, mode)

    @staticmethod
    def _live_label(status: str) -> str:
        return {
            "effective": TXT_USER_AUTH_LIVE_EFFECTIVE,
            "pending": TXT_USER_AUTH_LIVE_PENDING,
            "error": TXT_USER_AUTH_LIVE_ERROR,
        }.get(status, TXT_ADMIN_UNKNOWN)

    def onShowMenu(self):
        username = self._user()
        error = ""
        try:
            policy = load_policy(username)
        except UserPasswordPolicyError as exc:
            policy = UserPasswordPolicy()
            error = str(exc)

        try:
            networks = load_network_lists()
        except NetworkListError as exc:
            networks = NetworkLists({})
            error = error or str(exc)

        try:
            resolved = resolve_sources(policy)
        except UserPasswordPolicyError as exc:
            resolved = ()
            error = error or str(exc)

        try:
            status = live_status(username, policy)
        except UserPasswordPolicyError as exc:
            status = "error"
            error = error or str(exc)

        selected_cidrs = sum(
            len(networks.lists.get(name, ()))
            for name in policy.source_lists
        )
        self._setAppHeader(
            TXT_USER_AUTH_TITLE,
            "",
            c_menu_block_items([
                (TXT_USER_AUTH_USER, username),
                (TXT_USER_AUTH_MODE, self._mode_label(policy.mode)),
                (
                    TXT_ROOT_LIST_REFS,
                    TXT_ROOT_LIST_COUNT.format(
                        lists=len(policy.source_lists),
                        cidrs=selected_cidrs,
                    ),
                ),
                (TXT_ROOT_DIRECT, TXT_ROOT_CIDR_COUNT.format(count=len(policy.sources))),
                (TXT_ROOT_RESOLVED, TXT_ROOT_CIDR_COUNT.format(count=len(resolved))),
                (
                    TXT_TOTP_ACTIVE,
                    TXT_ADMIN_YES if totp_user_enabled(username) else TXT_ADMIN_NO,
                ),
                (TXT_USER_AUTH_LIVE, self._live_label(status)),
                (TXT_ROOT_STATUS, error or TXT_NETLIST_OK),
            ]),
            username,
        )

        self.menu = [
            c_menu_title_label(TXT_USER_AUTH_DESIRED_SECTION),
            c_menu_item(
                TXT_USER_AUTH_SET_MODE,
                "mode",
                self.set_mode,
                atRight=self._mode_label(policy.mode),
            ),
            c_menu_item(
                TXT_NETLIST_MENU,
                "lists",
                menu_network_lists(),
                atRight=TXT_ROOT_AVAILABLE_LIST_COUNT.format(
                    count=len(networks.lists)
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
            c_menu_title_label(TXT_USER_AUTH_RUNTIME_SECTION),
            c_menu_item(TXT_USER_AUTH_PREVIEW, "p", self.preview),
            c_menu_item(
                text_color(TXT_USER_AUTH_APPLY, en_color.BRIGHT_YELLOW),
                "a",
                self.apply,
                atRight=self._live_label(status),
            ),
        ]

    def set_mode(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        username = self._user()
        try:
            policy = load_policy(username)
        except UserPasswordPolicyError as exc:
            return str(exc)

        selected = select(
            TXT_USER_AUTH_MODE_HELP,
            [
                select_item(
                    TXT_USER_AUTH_MODE_INHERIT_DESC,
                    "i",
                    MODE_INHERIT,
                ),
                select_item(
                    TXT_USER_AUTH_MODE_DISABLED_DESC,
                    "d",
                    MODE_DISABLED,
                ),
                select_item(
                    TXT_USER_AUTH_MODE_SOURCES_DESC,
                    "s",
                    MODE_SOURCES,
                ),
            ],
            title=TXT_USER_AUTH_SET_MODE,
            processingText="",
        ).item
        if selected is None:
            return None

        candidate = UserPasswordPolicy(
            str(selected.data),
            policy.source_lists,
            policy.sources,
        )
        try:
            save_policy(username, candidate)
            return onSelReturn().okRet(TXT_USER_AUTH_SAVED)
        except UserPasswordPolicyError as exc:
            return str(exc)

    def edit_refs(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        username = self._user()
        try:
            policy = load_policy(username)
            lists = load_network_lists()
        except (UserPasswordPolicyError, NetworkListError) as exc:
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
                select_item(TXT_ROOT_LIST_SAVE, "s", data=("save", None)),
                select_item(TXT_ROOT_LIST_CLEAR, "c", data=("clear", None)),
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
                candidate = UserPasswordPolicy(
                    policy.mode,
                    tuple(name for name in available if name in selected),
                    policy.sources,
                )
                try:
                    save_policy(username, candidate)
                    return onSelReturn().okRet(TXT_USER_AUTH_SAVED)
                except UserPasswordPolicyError as exc:
                    return str(exc)

    def edit_direct(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        username = self._user()
        try:
            policy = load_policy(username)
        except UserPasswordPolicyError as exc:
            return str(exc)

        direct = edit_ip_cidr_list(
            policy.sources,
            title=TXT_USER_AUTH_DIRECT_TITLE.format(user=username),
            allowEmpty=True,
        )
        if direct is None:
            return None

        try:
            save_policy(
                username,
                UserPasswordPolicy(
                    policy.mode,
                    policy.source_lists,
                    direct,
                ),
            )
            return onSelReturn().okRet(TXT_USER_AUTH_SAVED)
        except UserPasswordPolicyError as exc:
            return str(exc)

    def preview(self, selItem: c_menu_item) -> None:
        del selItem
        cls()
        username = self._user()
        try:
            policy = load_policy(username)
            content = render_sshd(username, policy)
            if content:
                print(content)
            else:
                print(TXT_USER_AUTH_PREVIEW_INHERIT)
            print()
            print(TXT_USER_AUTH_PREVIEW_RESOLVED.format(
                count=len(resolve_sources(policy))
            ))
        except UserPasswordPolicyError as exc:
            print(TXT_USER_AUTH_PREVIEW_ERROR.format(error=exc))
        anyKey()

    def apply(self, selItem: c_menu_item) -> None | onSelReturn:
        del selItem
        username = self._user()
        try:
            policy = load_policy(username)
            if not confirm(TXT_USER_AUTH_APPLY_CONFIRM.format(
                user=username,
                mode=self._mode_label(policy.mode),
            )):
                return None
            with runtime_operation("ssh.user-password.apply"):
                result = apply_policy(username, policy)
            if result.status == "NO_CHANGE":
                return onSelReturn().okRet(TXT_USER_AUTH_NO_CHANGE)
            return onSelReturn().okRet(
                TXT_USER_AUTH_APPLIED.format(backup=result.backup)
            )
        except UserPasswordPolicyError as exc:
            return str(exc)
