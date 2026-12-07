from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, c_menu_title_label
from libs.JBLibs.ssh_security import inspect_admin_accounts
from libs.JBLibs.systemUserManager import sshUser
from libs.JBLibs.term import text_color, en_color
from .ssh_menu import ssh_menu, sshMenu_data
from .menu_user_edit import menu_user_edit
from .menu_root_security import menu_root_security


class menu_admin_security(ssh_menu):
    """Read-only overview of accounts with administrative privileges."""

    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    @staticmethod
    def _yes_no(value: bool | None) -> str:
        if value is True:
            return TXT_ADMIN_YES
        if value is False:
            return TXT_ADMIN_NO
        return TXT_ADMIN_UNKNOWN

    @staticmethod
    def _password(state) -> str:
        if state.locked is True:
            return TXT_ADMIN_PASSWORD_LOCKED
        if state.has_password is True:
            return TXT_ADMIN_PASSWORD_SET
        if state.has_password is False:
            return TXT_ADMIN_PASSWORD_EMPTY
        return TXT_ADMIN_UNKNOWN

    @staticmethod
    def _totp(state) -> str:
        if not state.package_installed or not state.pam_module_installed:
            return TXT_ADMIN_TOTP_NOT_INSTALLED
        if not state.user_secret_present:
            return TXT_ADMIN_TOTP_NO_SECRET
        if not state.user_secret_safe:
            return TXT_ADMIN_TOTP_UNSAFE_SECRET
        if not state.pam_sshd_enabled:
            return TXT_ADMIN_TOTP_NOT_ENABLED
        return TXT_ADMIN_TOTP_READY

    @staticmethod
    def _auth(state) -> str:
        cfg = state.effective_ssh
        if cfg is None:
            return TXT_ADMIN_UNKNOWN
        values = []
        if cfg.pubkey_authentication:
            values.append("key=" + cfg.pubkey_authentication)
        if cfg.password_authentication:
            values.append("pwd=" + cfg.password_authentication)
        if cfg.kbd_interactive_authentication:
            values.append("kbd=" + cfg.kbd_interactive_authentication)
        if cfg.authentication_methods:
            values.append("methods=" + cfg.authentication_methods)
        if state.uid0 and cfg.permit_root_login:
            values.append("root=" + cfg.permit_root_login)
        return ", ".join(values) if values else TXT_ADMIN_UNKNOWN

    def onShowMenu(self):
        rows = inspect_admin_accounts()
        self._setAppHeader(
            TXT_ADMIN_TITLE,
            "",
            c_menu_block_items([
                (TXT_ADMIN_COUNT, str(len(rows))),
                (TXT_ADMIN_NOTE, TXT_ADMIN_READ_ONLY),
            ]),
        )
        self.menu = [
            c_menu_item(TXT_ROOT_MENU, "root", menu_root_security()),
            None,
            c_menu_title_label(TXT_ADMIN_ACCOUNTS),
        ]
        for idx, row in enumerate(rows):
            role = TXT_ADMIN_UID0 if row.uid0 else (
                TXT_ADMIN_SUDO if row.effective_sudo is True or row.sudo_group else TXT_ADMIN_ADMIN
            )
            summary = TXT_ADMIN_SUMMARY.format(
                role=role,
                keys=row.authorized_keys,
                password=self._password(row.password),
                totp=self._totp(row.totp),
            )
            try:
                user = sshUser(row.username)
                target = menu_user_edit()
                data = sshMenu_data(user)
            except Exception:
                target = None
                data = None
            self.menu.append(c_menu_item(
                row.username,
                str(idx),
                target,
                None,
                data,
                atRight=summary,
            ))
        self.menu.extend([
            None,
            c_menu_title_label(TXT_ADMIN_EFFECTIVE_TITLE),
        ])
        for row in rows:
            self.menu.append(c_menu_item(
                text_color(row.username, color=en_color.CYAN),
                atRight=self._auth(row),
            ))
