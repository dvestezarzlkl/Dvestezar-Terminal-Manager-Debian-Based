"""Restricted SMB-only sibling; all ordinary ACL/group actions remain shared."""
from __future__ import annotations

import pwd
from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()
from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items
from libs.JBLibs.ssh_security import password_state
from libs.app.user_access_profiles import LocalProfileError, profile_record, terminal_restricted
from .menu_user_base import menu_user_base
from .menu_user_groups import group_summary_or_none
from .user_smb_profile import health


class menu_user_smb_only(menu_user_base):

    idleExitSafe = True
    smb_only = True
    titleShowSshPort = False

    def onShowMenu(self):
        username = self._mData.selectedUser.userName
        if not terminal_restricted(username):
            self._profile_changed = True
            self.menu = [c_menu_item(TXT_SMB_PROFILE_CHANGED)]
            return
        groups = group_summary_or_none(username)
        try:
            record = profile_record(username)
            entry = pwd.getpwnam(username)
            errors = health(username, record)
            locked = password_state(username).locked is True
            items = [
                (TXT_SMB_PROFILE_LABEL, "SMB ONLY" if not errors else "SMB ONLY !"),
                (TXT_SMB_PROFILE_HOME, entry.pw_dir),
                (TXT_MENU2_TITLE_48, entry.pw_shell),
                (TXT_USER_PWD_STATE, TXT_USER_PWD_LOCK if locked else TXT_SMB_PROFILE_DRIFT),
                (TXT_SMB_PROFILE_SSH, TXT_SMB_PROFILE_DENIED if not errors else TXT_SMB_PROFILE_DRIFT),
            ]
        except (LocalProfileError, KeyError, OSError):
            errors = (TXT_SMB_PROFILE_UNKNOWN,)
            items = [(TXT_SMB_PROFILE_LABEL, "PROFILE ?")]
        items.extend(self._identity_header(groups))
        self._setAppHeader(TXT_SMB_PROFILE_TITLE, "", c_menu_block_items(items), username)
        self.menu = [
            self._group_item(groups),
            self._samba_item(),
            self._profile_item(),
            self._mail_item(),
            self._delete_item(),
        ]
        for error in errors:
            self.menu.append(c_menu_item(TXT_SMB_PROFILE_DIAGNOSTIC.format(reason=error)))
