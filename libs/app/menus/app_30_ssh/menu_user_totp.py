from math import ceil
from time import time

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey, confirm
from libs.JBLibs.session_ack import is_pending_acknowledged
from libs.JBLibs.ssh_security import totp_state
from libs.JBLibs.term import clearRow, cls, en_color, savePos, sleep_ms, text_color
from .ssh_menu import ssh_menu
from libs.app.managed_user_profile_control import (
    FIELD_TOTP_POLICY,
    managed_profile_control,
)
from .security_profiles import PROFILE_PASSWORD_TOTP
from .menu_security_wizard import configure_security_profile
from .totp_manager import (
    TotpManagerError, TotpPaths, disable_user, enable_user,
    initialize_user, install_package, password_user_enabled, user_enabled,
)


class menu_user_totp(ssh_menu):
    def _managed_control(self):
        return managed_profile_control(self._user())

    def _managed_guard(self):
        control = self._managed_control()
        if not control.field_locked(FIELD_TOTP_POLICY):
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

    def onShowMenu(self):
        username = self._user()
        state = totp_state(username)
        key_enabled = user_enabled(username)
        password_enabled = password_user_enabled(username)
        enabled = key_enabled or password_enabled
        managed_control = self._managed_control()
        policy_locked = managed_control.field_locked(FIELD_TOTP_POLICY)
        self._setAppHeader(
            TXT_TOTP_TITLE,
            "",
            c_menu_block_items([
                (TXT_TOTP_USER, username),
                (TXT_TOTP_PACKAGE, TXT_ADMIN_YES if state.package_installed else TXT_ADMIN_NO),
                (TXT_TOTP_PAM_MODULE, TXT_ADMIN_YES if state.pam_module_installed else TXT_ADMIN_NO),
                (TXT_TOTP_PAM_SSH, TXT_ADMIN_YES if state.pam_sshd_enabled else TXT_ADMIN_NO),
                (TXT_TOTP_SECRET, TXT_ADMIN_YES if state.user_secret_present else TXT_ADMIN_NO),
                (TXT_TOTP_SECRET_SAFE, TXT_ADMIN_YES if state.user_secret_safe else TXT_ADMIN_NO),
                (TXT_TOTP_ACTIVE, TXT_ADMIN_YES if enabled else TXT_ADMIN_NO),
            ]),
            username,
        )
        self.menu = [c_menu_title_label(TXT_TOTP_ACTIONS)]
        if policy_locked:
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
        if not state.package_installed or not state.pam_module_installed:
            self.menu.append(c_menu_item(
                text_color(TXT_TOTP_INSTALL, en_color.GREEN),
                "install",
                self.install,
            ))
        if username == "root":
            self.menu.append(c_menu_item(
                text_color(TXT_TOTP_ROOT_NOTE, en_color.YELLOW)
            ))
            return
        if state.package_installed and state.pam_module_installed:
            self.menu.append(c_menu_item(
                TXT_TOTP_INITIALIZE,
                "init",
                self.initialize,
            ))
        if state.user_secret_safe and self._mData.selectedUser.isSudoer:
            self.menu.append(c_menu_item(
                text_color(
                    TXT_TOTP_PASSWORD_PROFILE,
                    en_color.BRIGHT_YELLOW,
                ),
                "pwdtotp",
                self.enable_password,
                enabled=not policy_locked,
                atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if policy_locked else ""),
            ))
        if state.user_secret_safe and not enabled:
            if self._mData.selectedUser.isSudoer:
                self.menu.append(c_menu_item(
                    text_color(TXT_TOTP_ENABLE, en_color.BRIGHT_YELLOW),
                    "enable",
                    self.enable,
                    enabled=not policy_locked,
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if policy_locked else ""),
                ))
            else:
                self.menu.append(c_menu_item(
                    text_color(TXT_TOTP_ENABLE_ADMIN_ONLY, en_color.BRIGHT_BLACK)
                ))
        if key_enabled:
            self.menu.append(c_menu_item(
                text_color(TXT_TOTP_DISABLE, en_color.YELLOW),
                "disable",
                self.disable,
                enabled=not policy_locked,
                atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if policy_locked else ""),
            ))

    def install(self, selItem: c_menu_item) -> None | onSelReturn:
        if not confirm(TXT_TOTP_INSTALL_CONFIRM):
            return None
        cls()
        print(TXT_TOTP_INSTALLING)
        try:
            install_package()
            return onSelReturn().okRet(TXT_TOTP_INSTALLED)
        except TotpManagerError as exc:
            return str(exc)

    def initialize(self, selItem: c_menu_item) -> None | onSelReturn:
        username = self._user()
        from libs.app.user_access_profiles import terminal_restricted
        if terminal_restricted(username):
            return onSelReturn().errRet("SMB-only profile prohibits terminal access changes.")
        if not confirm(TXT_TOTP_INIT_CONFIRM.format(user=username)):
            return None
        cls()
        print(TXT_TOTP_INIT_HINT)
        try:
            initialize_user(username)
            anyKey()
            return onSelReturn().okRet(TXT_TOTP_INIT_DONE)
        except TotpManagerError as exc:
            anyKey()
            return str(exc)

    def _acknowledge(self, token: str, expires_at: float) -> bool:
        username = self._user()
        initial = max(0, ceil(expires_at - time()))
        print(TXT_TOTP_ACK.format(
            user=username, token=token, seconds=initial
        ))
        savePos()
        last = None
        path = TotpPaths().pending_ack
        while True:
            if is_pending_acknowledged(token, path=path):
                clearRow(1)
                print(TXT_TOTP_ACK_RECEIVED)
                return True
            remaining = max(0, ceil(expires_at - time()))
            if remaining <= 0:
                clearRow(1)
                print(TXT_TOTP_ACK_TIMEOUT)
                return False
            if remaining != last:
                clearRow(1)
                print(TXT_TOTP_ACK_WAIT.format(seconds=remaining), end="", flush=True)
                last = remaining
            sleep_ms(100)

    def enable_password(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        del selItem
        return configure_security_profile(
            self._user(),
            PROFILE_PASSWORD_TOTP,
        )

    def enable(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        username = self._user()
        if not confirm(TXT_TOTP_ENABLE_CONFIRM.format(user=username)):
            return None
        try:
            result = enable_user(username, acknowledge=self._acknowledge)
            if result.status == "APPLIED":
                return onSelReturn().okRet(TXT_TOTP_ENABLED)
            if result.status == "NO_CHANGE":
                return onSelReturn().okRet(TXT_TOTP_ALREADY_ENABLED)
            return TXT_TOTP_ROLLED_BACK.format(backup=result.backup)
        except TotpManagerError as exc:
            return str(exc)

    def disable(self, selItem: c_menu_item) -> None | onSelReturn:
        if (blocked:=self._managed_guard()):
            return blocked
        username = self._user()
        if not confirm(TXT_TOTP_DISABLE_CONFIRM.format(user=username)):
            return None
        try:
            changed = disable_user(username)
            return onSelReturn().okRet(
                TXT_TOTP_DISABLED if changed else TXT_TOTP_ALREADY_DISABLED
            )
        except TotpManagerError as exc:
            return str(exc)
