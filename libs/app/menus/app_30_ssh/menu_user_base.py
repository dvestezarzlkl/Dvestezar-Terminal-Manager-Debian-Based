"""Common ordinary Unix identity UI; SSH and SMB-only are sibling menus."""
from __future__ import annotations

import pwd
from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, onSelReturn
from libs.JBLibs.input import confirm, anyKey, get_input, get_pwd_confirm, select, select_item
from libs.JBLibs.term import cls, text_color, en_color
from libs.app import mail_hlp, user_contact
from libs.app.user_access_profiles import (
    LocalProfileError, profile_record, terminal_restricted,
)
from libs.app.runtime_lock import RuntimeLockError
from libs.JBLibs import samba_passdb as samba
from .ssh_menu import ssh_menu
from .menu_user_groups import menu_user_groups, primary_group_label, supplementary_count_label
from .menu_user_samba import menu_user_samba, samba_status_label, delete_system_user, _perform, _ownership_reason
from .user_smb_profile import enable_smb_only, release_smb_only, health


class menu_user_base(ssh_menu):
    """Common actions, never SSH key/TOTP/sudo/shell/password actions."""
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True
    smb_only = False
    _profile_changed = False

    def run(self, item=None):
        # Reuse the normal c_menu lifecycle for both siblings. An explicit
        # transition returns from the old detail and opens the new class.
        if item is None or not getattr(item, "data", None):
            return super().run(item)
        username = item.data.selectedUser.userName
        screen = self
        while True:
            restricted = terminal_restricted(username)
            if restricted != screen.smb_only:
                from .menu_user_edit import menu_user_edit
                from .menu_user_smb_only import menu_user_smb_only
                screen = menu_user_smb_only() if restricted else menu_user_edit()
                screen.minMenuWidth = max(screen.minMenuWidth, self.minMenuWidth)
            screen._profile_changed = False
            result = ssh_menu.run(screen, item)
            if result or not screen._profile_changed:
                return result

    def _identity_header(self, groups):
        username = self._mData.selectedUser.userName
        return [
            (TXT_MENU2_TITLE_40, user_contact.get_user_email(username) or TXT_MENU2_TITLE_41),
            (TXT_GROUPS_PRIMARY, primary_group_label(groups)),
            (TXT_GROUPS_SUPPLEMENTARY, supplementary_count_label(groups)),
        ]

    def _group_item(self, groups):
        return c_menu_item(TXT_GROUPS_MENU, "groups", menu_user_groups(),
                           data=self._mData, atRight=supplementary_count_label(groups))

    def _samba_item(self):
        username = self._mData.selectedUser.userName
        return c_menu_item(TXT_SAMBA_MENU, "smb", menu_user_samba(), data=self._mData,
                           atRight=samba_status_label(username))

    def _profile_item(self):
        return c_menu_item(TXT_SMB_PROFILE_CHANGE, "profile", self.changeProfile)

    def _delete_item(self):
        return c_menu_item(text_color(TXT_MENU2_TITLE_08, color=en_color.RED), "d", self.deleteUser)

    def _mail_item(self):
        return c_menu_item(TXT_MENU2_TITLE_42, "mail", self.setUserMail)

    def changeProfile(self, selItem):
        username = self._mData.selectedUser.userName
        try:
            reason = _ownership_reason(username)
            if reason:
                return onSelReturn().errRet(reason)
            record = profile_record(username)
            state = samba.inspect_account(username)
            if record is None:
                if state.state not in (samba.ABSENT, samba.PRESENT, samba.DISABLED):
                    return onSelReturn().errRet(TXT_SAMBA_UNAVAILABLE)
                if not confirm(TXT_SMB_PROFILE_ENABLE_CONFIRM.format(user=username)):
                    return None
                password = get_pwd_confirm() if state.state == samba.ABSENT else None
                if state.state == samba.ABSENT and not password:
                    return None
                active = enable_smb_only(username, allow_absent=state.state == samba.ABSENT)
                if state.state == samba.ABSENT:
                    _perform(username, password, state, active.uid, "create")
            else:
                choice = select(
                    TXT_SMB_PROFILE_CHANGE,
                    [select_item(TXT_SMB_PROFILE_REPAIR, data="repair"),
                     select_item(TXT_SMB_PROFILE_RELEASE, data="release")],
                    title=TXT_SMB_PROFILE_CHANGE, processingText="",
                ).item
                if choice is None:
                    return None
                if choice.data == "repair":
                    if not confirm(TXT_SMB_PROFILE_ENABLE_CONFIRM.format(user=username)):
                        return None
                    password = get_pwd_confirm() if state.state == samba.ABSENT else None
                    if state.state == samba.ABSENT and not password:
                        return None
                    active = enable_smb_only(username, allow_absent=state.state == samba.ABSENT)
                    if state.state == samba.ABSENT:
                        _perform(username, password, state, active.uid, "create")
                elif choice.data == "release":
                    if not confirm(TXT_SMB_PROFILE_RELEASE_CONFIRM.format(user=username)):
                        return None
                    release_smb_only(username)
                else:
                    return onSelReturn().errRet(TXT_SMB_PROFILE_CHANGED)
            self._profile_changed = True
            return onSelReturn(ok=TXT_SMB_PROFILE_SAVED, endMenu=True)
        except (LocalProfileError, samba.SambaPassdbError, RuntimeLockError, OSError) as exc:
            # A failed transition may have persisted a pending restriction;
            # never reopen the unrestricted sibling when the marker exists.
            self._profile_changed = terminal_restricted(username) != self.smb_only
            return onSelReturn(err=TXT_SMB_PROFILE_FAILED.format(reason=str(exc)),
                               endMenu=self._profile_changed)

    def setUserMail(self,selItem:c_menu_item) -> onSelReturn:
        username=self._mData.selectedUser.userName
        current=user_contact.get_user_email(username) or TXT_MENU2_TITLE_41
        value=get_input(
            TXT_MENU2_TITLE_43,
            accept_empty=True,
            rgx=lambda x: x == "" or mail_hlp.is_valid_mail_address(x),
            clearScreen=True,
            errTx=TXT_MENU2_TITLE_45,
            titleNote=TXT_MENU2_TITLE_44.format(mail=current),
        )
        if value is None:
            return None
        ok,error=user_contact.set_user_email(username,value)
        if not ok:
            return error
        cls()
        print(TXT_MENU2_TITLE_46 if value else TXT_MENU2_TITLE_47)
        anyKey()
        return None

    def deleteUser(self,selItem:c_menu_item) -> onSelReturn:
        """Confirmed backup, Samba identity cleanup and verified Unix removal."""
        username = self._mData.selectedUser.userName
        if username == "root":
            return TXT_ROOT_PROTECTED
        error = delete_system_user(username)
        if error:
            return error
        # A cancelled confirmation must not close the still-existing user menu.
        import pwd
        try:
            pwd.getpwnam(username)
        except KeyError:
            return onSelReturn(endMenu=True)
        return None
