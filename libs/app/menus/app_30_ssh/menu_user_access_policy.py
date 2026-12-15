from __future__ import annotations

from math import ceil
from time import time

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import (
    c_menu_block_items,
    c_menu_item,
    c_menu_title_label,
    onSelReturn,
)
from libs.JBLibs.input import (
    anyKey,
    confirm,
    edit_ip_cidr_list,
    select,
    select_item,
)
from libs.JBLibs.session_ack import is_pending_acknowledged
from libs.JBLibs.term import (
    clearRow,
    cls,
    en_color,
    savePos,
    sleep_ms,
    text_color,
)
from libs.app.managed_user_profile_control import (
    FIELD_SSH_ACCESS,
    managed_profile_control,
)
from libs.app.network_lists import (
    NetworkListError,
    NetworkLists,
    load as load_network_lists,
)
from libs.app.runtime_lock import runtime_operation
from libs.app.menu_network_lists import menu_network_lists, TXT_NETLIST_MENU, TXT_NETLIST_OK
from .ssh_menu import ssh_menu
from .totp_manager import user_enabled as totp_user_enabled
from .user_access_policy import (
    AXIS_PASSWORD,
    AXIS_PUBLIC_KEY,
    MODE_ANY,
    MODE_CIDR,
    MODE_INHERIT,
    MODE_OFF,
    AccessAxisPolicy,
    UserAccessPolicy,
    UserAccessPolicyError,
    UserAccessPolicyPaths,
    apply_policy,
    backend_status,
    candidate_config,
    live_status,
    load_policy,
    resolve_axis_sources,
    save_policy,
    validate_desired,
)


def wait_user_access_ack(
    username: str,
    token: str,
    expires_at: float,
    *,
    paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> bool:
    """Wait for the existing fresh-session SSH acknowledgement workflow."""
    initial = max(0, ceil(expires_at - time()))
    print(TXT_USER_ACCESS_ACK.format(
        user=username,
        token=token,
        seconds=initial,
    ))
    savePos()
    last = None
    while True:
        if is_pending_acknowledged(token, path=paths.pending_ack):
            clearRow(1)
            print(TXT_USER_ACCESS_ACK_RECEIVED)
            return True
        remaining = max(0, ceil(expires_at - time()))
        if remaining <= 0:
            clearRow(1)
            print(TXT_USER_ACCESS_ACK_TIMEOUT)
            return False
        if remaining != last:
            clearRow(1)
            print(
                TXT_USER_ACCESS_ACK_WAIT.format(seconds=remaining),
                end="",
                flush=True,
            )
            last = remaining
        sleep_ms(100)


class menu_user_access_policy(ssh_menu):
    def _managed_control(self):
        return managed_profile_control(self._user())

    def _managed_guard(self):
        control = self._managed_control()
        if not control.field_locked(FIELD_SSH_ACCESS):
            return None
        return TXT_IDENTITY_TEMPLATE_MANAGED_FIELD_LOCKED.format(
            mode=control.mode,
            profile=control.profile_key or TXT_IDENTITY_TEMPLATE_HUB_NONE,
            revision=control.revision,
        )

    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def _user(self) -> str:
        return self._mData.selectedUser.userName

    @staticmethod
    def _mode_label(mode: str) -> str:
        return {
            MODE_INHERIT: TXT_USER_ACCESS_MODE_INHERIT,
            MODE_OFF: TXT_USER_ACCESS_MODE_OFF,
            MODE_ANY: TXT_USER_ACCESS_MODE_ANY,
            MODE_CIDR: TXT_USER_ACCESS_MODE_CIDR,
        }.get(mode, mode)

    @staticmethod
    def _live_label(status: str) -> str:
        return {
            "effective": TXT_USER_ACCESS_LIVE_EFFECTIVE,
            "pending": TXT_USER_ACCESS_LIVE_PENDING,
            "error": TXT_USER_ACCESS_LIVE_ERROR,
        }.get(status, TXT_ADMIN_UNKNOWN)

    @staticmethod
    def _backend_label(value: str) -> str:
        return {
            "dropin": TXT_USER_ACCESS_BACKEND_DROPIN,
            "main": TXT_USER_ACCESS_BACKEND_MAIN,
        }.get(value, value or TXT_ADMIN_UNKNOWN)

    @staticmethod
    def _axis(policy: UserAccessPolicy, axis_name: str) -> AccessAxisPolicy:
        if axis_name == AXIS_PASSWORD:
            return policy.password
        if axis_name == AXIS_PUBLIC_KEY:
            return policy.public_key
        raise UserAccessPolicyError(f"Unknown access axis: {axis_name}")

    @staticmethod
    def _replace_axis(
        policy: UserAccessPolicy,
        axis_name: str,
        axis: AccessAxisPolicy,
    ) -> UserAccessPolicy:
        if axis_name == AXIS_PASSWORD:
            return UserAccessPolicy(
                password=axis,
                public_key=policy.public_key,
            )
        if axis_name == AXIS_PUBLIC_KEY:
            return UserAccessPolicy(
                password=policy.password,
                public_key=axis,
            )
        raise UserAccessPolicyError(f"Unknown access axis: {axis_name}")

    @staticmethod
    def _axis_label(axis_name: str) -> str:
        return (
            TXT_USER_ACCESS_PASSWORD
            if axis_name == AXIS_PASSWORD
            else TXT_USER_ACCESS_PUBLIC_KEY
        )

    @staticmethod
    def _resolved_count(axis: AccessAxisPolicy) -> int | None:
        if axis.mode != MODE_CIDR:
            return None
        try:
            return len(resolve_axis_sources(axis))
        except UserAccessPolicyError:
            return None

    def _axis_summary(self, axis: AccessAxisPolicy) -> str:
        resolved = self._resolved_count(axis)
        if axis.mode != MODE_CIDR:
            return self._mode_label(axis.mode)
        return TXT_USER_ACCESS_AXIS_CIDR_SUMMARY.format(
            mode=self._mode_label(axis.mode),
            lists=len(axis.source_lists),
            direct=len(axis.sources),
            resolved="?" if resolved is None else resolved,
        )

    def onShowMenu(self):
        username = self._user()
        error = ""
        managed_control = self._managed_control()
        access_locked = managed_control.field_locked(FIELD_SSH_ACCESS)

        try:
            policy = load_policy(username)
        except UserAccessPolicyError as exc:
            policy = UserAccessPolicy()
            error = str(exc)

        try:
            networks = load_network_lists()
        except NetworkListError as exc:
            networks = NetworkLists({})
            error = error or str(exc)

        try:
            validate_desired(username, policy)
        except UserAccessPolicyError as exc:
            error = error or str(exc)

        try:
            status = live_status(username, policy)
        except UserAccessPolicyError as exc:
            status = "error"
            error = error or str(exc)

        try:
            backend = backend_status()
        except UserAccessPolicyError as exc:
            backend = ""
            error = error or str(exc)

        self._setAppHeader(
            TXT_USER_ACCESS_TITLE,
            "",
            c_menu_block_items([
                (TXT_USER_ACCESS_USER, username),
                (
                    TXT_USER_ACCESS_PASSWORD,
                    self._axis_summary(policy.password),
                ),
                (
                    TXT_USER_ACCESS_PUBLIC_KEY,
                    self._axis_summary(policy.public_key),
                ),
                (
                    TXT_TOTP_ACTIVE,
                    TXT_ADMIN_YES
                    if totp_user_enabled(username)
                    else TXT_ADMIN_NO,
                ),
                (
                    TXT_USER_ACCESS_BACKEND,
                    self._backend_label(backend),
                ),
                (
                    TXT_USER_ACCESS_LIVE,
                    self._live_label(status),
                ),
                (
                    TXT_ROOT_STATUS,
                    error or TXT_NETLIST_OK,
                ),
            ]),
            username,
        )

        self.menu = []
        if access_locked:
            self.menu.append(c_menu_item(
                text_color(
                    TXT_IDENTITY_TEMPLATE_MANAGED_LOCK_NOTICE.format(
                        mode=managed_control.mode,
                        profile=(
                            managed_control.profile_key
                            or TXT_IDENTITY_TEMPLATE_HUB_NONE
                        ),
                        revision=managed_control.revision,
                    ),
                    color=en_color.YELLOW,
                ),
                enabled=False,
            ))
        self.menu.extend([
            c_menu_item(
                TXT_NETLIST_MENU,
                "lists",
                menu_network_lists(),
                atRight=TXT_ROOT_AVAILABLE_LIST_COUNT.format(
                    count=len(networks.lists)
                ),
            ),
            None,
            c_menu_title_label(TXT_USER_ACCESS_PASSWORD_SECTION),
            c_menu_item(
                TXT_USER_ACCESS_MODE,
                "pmode",
                self.set_mode,
                data=AXIS_PASSWORD,
                atRight=self._mode_label(policy.password.mode),
                enabled=not access_locked,
            ),
            c_menu_item(
                TXT_ROOT_EDIT_LIST_REFS,
                "prefs",
                self.edit_refs,
                data=AXIS_PASSWORD,
                atRight=TXT_ROOT_SELECTED_LIST_COUNT.format(
                    count=len(policy.password.source_lists)
                ),
                enabled=not access_locked,
            ),
            c_menu_item(
                TXT_ROOT_EDIT_DIRECT,
                "pdirect",
                self.edit_direct,
                data=AXIS_PASSWORD,
                atRight=TXT_ROOT_CIDR_COUNT.format(
                    count=len(policy.password.sources)
                ),
                enabled=not access_locked,
            ),
            None,
            c_menu_title_label(TXT_USER_ACCESS_KEY_SECTION),
            c_menu_item(
                TXT_USER_ACCESS_MODE,
                "kmode",
                self.set_mode,
                data=AXIS_PUBLIC_KEY,
                atRight=self._mode_label(policy.public_key.mode),
                enabled=not access_locked,
            ),
            c_menu_item(
                TXT_ROOT_EDIT_LIST_REFS,
                "krefs",
                self.edit_refs,
                data=AXIS_PUBLIC_KEY,
                atRight=TXT_ROOT_SELECTED_LIST_COUNT.format(
                    count=len(policy.public_key.source_lists)
                ),
                enabled=not access_locked,
            ),
            c_menu_item(
                TXT_ROOT_EDIT_DIRECT,
                "kdirect",
                self.edit_direct,
                data=AXIS_PUBLIC_KEY,
                atRight=TXT_ROOT_CIDR_COUNT.format(
                    count=len(policy.public_key.sources)
                ),
                enabled=not access_locked,
            ),
            None,
            c_menu_title_label(TXT_USER_ACCESS_RUNTIME_SECTION),
            c_menu_item(
                TXT_USER_ACCESS_PREVIEW,
                "p",
                self.preview,
            ),
            c_menu_item(
                text_color(
                    TXT_USER_ACCESS_APPLY,
                    en_color.BRIGHT_YELLOW,
                ),
                "a",
                self.apply,
                atRight=(
                    TXT_IDENTITY_TEMPLATE_MANAGED_SHORT
                    if access_locked
                    else self._live_label(status)
                ),
                enabled=not access_locked,
            ),
        ])

    def set_mode(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        username = self._user()
        axis_name = str(selItem.data)
        try:
            policy = load_policy(username)
            axis = self._axis(policy, axis_name)
        except UserAccessPolicyError as exc:
            return str(exc)

        selected = select(
            TXT_USER_ACCESS_MODE_HELP.format(
                axis=self._axis_label(axis_name)
            ),
            [
                select_item(
                    TXT_USER_ACCESS_MODE_INHERIT_DESC,
                    "i",
                    MODE_INHERIT,
                ),
                select_item(
                    TXT_USER_ACCESS_MODE_OFF_DESC,
                    "o",
                    MODE_OFF,
                ),
                select_item(
                    TXT_USER_ACCESS_MODE_ANY_DESC,
                    "a",
                    MODE_ANY,
                ),
                select_item(
                    TXT_USER_ACCESS_MODE_CIDR_DESC,
                    "c",
                    MODE_CIDR,
                ),
            ],
            title=TXT_USER_ACCESS_MODE_TITLE.format(
                axis=self._axis_label(axis_name)
            ),
            processingText="",
        ).item
        if selected is None:
            return None

        candidate_axis = AccessAxisPolicy(
            str(selected.data),
            axis.source_lists,
            axis.sources,
        )
        try:
            save_policy(
                username,
                self._replace_axis(
                    policy,
                    axis_name,
                    candidate_axis,
                ),
            )
            return onSelReturn().okRet(TXT_USER_ACCESS_SAVED)
        except UserAccessPolicyError as exc:
            return str(exc)

    def edit_refs(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        username = self._user()
        axis_name = str(selItem.data)
        try:
            policy = load_policy(username)
            axis = self._axis(policy, axis_name)
            lists = load_network_lists()
        except (UserAccessPolicyError, NetworkListError) as exc:
            return str(exc)

        selected = set(axis.source_lists)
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
                TXT_USER_ACCESS_LIST_SELECT_HELP.format(
                    axis=self._axis_label(axis_name)
                ),
                items,
                title=TXT_USER_ACCESS_LIST_TITLE.format(
                    axis=self._axis_label(axis_name)
                ),
                subTitle=c_menu_block_items([
                    (
                        TXT_ROOT_LIST_REFS,
                        TXT_ROOT_SELECTED_LIST_COUNT.format(
                            count=len(selected)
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
                candidate_axis = AccessAxisPolicy(
                    axis.mode,
                    tuple(
                        name
                        for name in available
                        if name in selected
                    ),
                    axis.sources,
                )
                try:
                    save_policy(
                        username,
                        self._replace_axis(
                            policy,
                            axis_name,
                            candidate_axis,
                        ),
                    )
                    return onSelReturn().okRet(
                        TXT_USER_ACCESS_SAVED
                    )
                except UserAccessPolicyError as exc:
                    return str(exc)

    def edit_direct(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        username = self._user()
        axis_name = str(selItem.data)
        try:
            policy = load_policy(username)
            axis = self._axis(policy, axis_name)
        except UserAccessPolicyError as exc:
            return str(exc)

        direct = edit_ip_cidr_list(
            axis.sources,
            title=TXT_USER_ACCESS_DIRECT_TITLE.format(
                axis=self._axis_label(axis_name),
                user=username,
            ),
            allowEmpty=True,
        )
        if direct is None:
            return None

        try:
            save_policy(
                username,
                self._replace_axis(
                    policy,
                    axis_name,
                    AccessAxisPolicy(
                        axis.mode,
                        axis.source_lists,
                        direct,
                    ),
                ),
            )
            return onSelReturn().okRet(TXT_USER_ACCESS_SAVED)
        except UserAccessPolicyError as exc:
            return str(exc)

    def preview(self, selItem: c_menu_item) -> None:
        del selItem
        cls()
        username = self._user()
        try:
            policy = load_policy(username)
            content = candidate_config(username, policy)
            backend = backend_status()
            print(
                TXT_USER_ACCESS_PREVIEW_BACKEND.format(
                    backend=self._backend_label(backend)
                )
            )
            print()
            if content:
                print(content)
            else:
                print(TXT_USER_ACCESS_PREVIEW_INHERIT)
            pwd_count = (
                len(resolve_axis_sources(policy.password))
                if policy.password.mode == MODE_CIDR
                else 0
            )
            key_count = (
                len(resolve_axis_sources(policy.public_key))
                if policy.public_key.mode == MODE_CIDR
                else 0
            )
            print()
            print(
                TXT_USER_ACCESS_PREVIEW_COUNTS.format(
                    password=pwd_count,
                    key=key_count,
                )
            )
        except UserAccessPolicyError as exc:
            print(
                TXT_USER_ACCESS_PREVIEW_ERROR.format(
                    error=exc
                )
            )
        anyKey()

    def _acknowledge(self, token: str, expires_at: float) -> bool:
        return wait_user_access_ack(
            self._user(),
            token,
            expires_at,
        )

    def apply(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        del selItem
        username = self._user()
        try:
            policy = load_policy(username)
            validate_desired(username, policy)
            if not confirm(
                TXT_USER_ACCESS_APPLY_CONFIRM.format(
                    user=username,
                    password=self._mode_label(
                        policy.password.mode
                    ),
                    key=self._mode_label(
                        policy.public_key.mode
                    ),
                )
            ):
                return None

            with runtime_operation("ssh.user-access.apply"):
                result = apply_policy(
                    username,
                    policy,
                    acknowledge=self._acknowledge,
                )

            if result.status == "NO_CHANGE":
                return onSelReturn().okRet(
                    TXT_USER_ACCESS_NO_CHANGE
                )
            if result.status == "ROLLED_BACK":
                return TXT_USER_ACCESS_ROLLED_BACK.format(
                    backup=result.backup,
                )
            return onSelReturn().okRet(
                TXT_USER_ACCESS_APPLIED.format(
                    backend=self._backend_label(result.backend),
                    backup=result.backup,
                )
            )
        except UserAccessPolicyError as exc:
            return str(exc)
