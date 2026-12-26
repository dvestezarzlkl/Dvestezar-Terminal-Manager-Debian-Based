from collections.abc import Callable

from .lng.default import *
from libs.JBLibs.helper import loadLng, userExists
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_block_items, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey, confirm
from libs.JBLibs.ssh_security import PasswordState, authorized_key_count, password_state
from libs.JBLibs.systemUserManager import sshMng
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import cls, en_color, text_color
from libs.app import ssh_key_bundle, user_contact
from libs.app.managed_user_profile_control import (
    FIELD_AUTHORIZED_KEYS,
    FIELD_DIALOUT,
    FIELD_PASSWORD_STATE,
    FIELD_PRIVILEGE,
    FIELD_SHELL,
    ManagedProfileControl,
    managed_profile_control,
)
from libs.app.user_access_profiles import terminal_restricted
from .menu_user_access_policy import access_mode_label, menu_user_access_policy
from .menu_user_authorized_keys import menu_user_authorized_keys
from .menu_user_base import menu_user_base
from .menu_user_groups import group_summary_or_none, primary_group_label, supplementary_count_label
from .menu_user_key_edit import menu_user_key_edit
from .menu_user_login_history import LOGIN_HISTORY_LIMIT, menu_user_login_history
from .menu_user_samba import change_system_password
from .menu_user_template_preview import menu_user_template_preview
from .menu_user_totp import menu_user_totp
from .ssh_menu import sshMenu_data, ssh_menu
from .user_access_policy import UserAccessPolicyError, load_policy as load_user_access_policy

_MENU_NAME_: str = TXT_MAIN_NAME


class _UserSection(ssh_menu):
    """A detail page whose items reuse the selected account's callbacks."""

    idleExitSafe = True

    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def __init__(
        self, title: str, items: Callable[[], list[c_menu_item | None]],
    ) -> None:
        super().__init__()
        self._section_title = title
        self._items = items

    def onShowMenu(self) -> None:
        username = self._mData.selectedUser.userName
        self._setAppHeader(self._section_title, "", systemUser=username)
        if terminal_restricted(username):
            self.menu = [c_menu_item(TXT_SMB_PROFILE_CHANGED)]
        else:
            self.menu = self._items()


class menu_user_edit(menu_user_base):

    idleExitSafe = True
    def _managed_control(self) -> ManagedProfileControl:
        return managed_profile_control(self._mData.selectedUser.userName)

    def _managed_guard(self, field: str):
        if terminal_restricted(self._mData.selectedUser.userName):
            return TXT_SMB_PROFILE_TERMINAL_BLOCKED
        control = self._managed_control()
        if not control.field_locked(field):
            return None
        return TXT_IDENTITY_TEMPLATE_MANAGED_FIELD_LOCKED.format(
            mode=control.mode,
            profile=control.profile_key or TXT_IDENTITY_TEMPLATE_HUB_NONE,
            revision=control.revision,
        )

    @staticmethod
    def _password_label(state: PasswordState) -> str:
        if state.locked is True:
            return text_color(TXT_USER_PWD_LOCK, en_color.BRIGHT_GREEN)
        if state.has_password is True:
            return text_color(TXT_USER_PWD_SET, en_color.BRIGHT_YELLOW)
        if state.has_password is False:
            return text_color(TXT_USER_PWD_NONE, en_color.BRIGHT_GREEN)
        return text_color(TXT_USER_PWD_NA, en_color.BRIGHT_BLACK)

    @staticmethod
    def _access_summary(username: str) -> str:
        if username == "root":
            return ""
        try:
            policy = load_user_access_policy(username)
        except UserAccessPolicyError:
            return text_color(TXT_ADMIN_UNKNOWN, en_color.BRIGHT_BLACK)
        return TXT_USER_ACCESS_SHORT_SUMMARY.format(
            password=access_mode_label(policy.password.mode, colored=True),
            key=access_mode_label(policy.public_key.mode, colored=True),
        )

    def onShowMenu(self) -> None:
        user = self._mData.selectedUser
        username = user.userName
        if terminal_restricted(username):
            self._profile_changed = True
            self.menu = [c_menu_item(TXT_SMB_PROFILE_CHANGED)]
            return

        user.refresh()
        active_count = authorized_key_count(username)
        groups = group_summary_or_none(username)
        managed_control = self._managed_control()
        shell = sshMng.getUserShell(username)
        shell_color = en_color.BRIGHT_GREEN if sshMng.userUsesBash(username) else en_color.BRIGHT_YELLOW
        managed_keys = text_color(
            str(user.keyCount), en_color.BRIGHT_GREEN if user.keyCount else en_color.BRIGHT_BLACK,
        )
        active_keys = text_color(
            str(active_count), en_color.BRIGHT_GREEN if active_count else en_color.BRIGHT_BLACK,
        )
        title = f"{TXT_MENU2_TITLE_01} ({TXT_MENU_01 if user.hasSudo else TXT_MENU_00})"
        self._setAppHeader(
            title, "",
            c_menu_block_items([
                (TXT_SSH_KEY_MANAGED, managed_keys),
                (TXT_SSH_KEY_AUTHORIZED, active_keys),
                (TXT_MENU2_TITLE_40, user_contact.get_user_email(username) or TXT_MENU2_TITLE_41),
                (TXT_MENU2_TITLE_48, text_color(shell or TXT_MENU2_TITLE_49, shell_color)),
                (TXT_USER_PWD_STATE, self._password_label(password_state(username))),
                (TXT_GROUPS_PRIMARY, primary_group_label(groups)),
                (TXT_GROUPS_SUPPLEMENTARY, supplementary_count_label(groups)),
            ]),
            username,
        )

        self.menu = [c_menu_title_label(TXT_SSH_USER_DETAIL_ACTIONS)]
        if managed_control.authoritative:
            self.menu.append(c_menu_item(
                text_color(
                    TXT_IDENTITY_TEMPLATE_MANAGED_LOCK_NOTICE.format(
                        mode=managed_control.mode,
                        profile=managed_control.profile_key or TXT_IDENTITY_TEMPLATE_HUB_NONE,
                        revision=managed_control.revision,
                    ),
                    en_color.BRIGHT_YELLOW,
                ),
                enabled=False,
            ))

        self.menu.extend([
            c_menu_item(
                TXT_SSH_USER_KEYS_MENU, "keys",
                _UserSection(TXT_SSH_USER_KEYS_MENU, self._key_items), data=self._mData,
                atRight=TXT_SSH_USER_KEYS_SUMMARY.format(managed=managed_keys, active=active_keys),
            ),
            c_menu_item(
                TXT_SSH_USER_ACCESS_MENU, "access",
                _UserSection(TXT_SSH_USER_ACCESS_MENU, self._access_items), data=self._mData,
                atRight=self._access_summary(username),
            ),
            c_menu_item(
                TXT_LOGIN_HISTORY_MENU, "logins", menu_user_login_history(),
                data=self._mData, atRight=TXT_LOGIN_HISTORY_LAST.format(count=LOGIN_HISTORY_LIMIT),
            ),
            c_menu_item(
                TXT_SSH_USER_ACCOUNT_MENU, "account",
                _UserSection(TXT_SSH_USER_ACCOUNT_MENU, self._account_items),
                onAfterSelect=self._after_account, data=self._mData,
            ),
            self._samba_item(),
        ])

    def _key_items(self) -> list[c_menu_item | None]:
        user = self._mData.selectedUser
        user.refresh()
        locked = self._managed_control().field_locked(FIELD_AUTHORIZED_KEYS)
        hint = TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if locked else ""
        items: list[c_menu_item | None] = [
            c_menu_item(
                text_color(TXT_MENU2_TITLE_03, en_color.BRIGHT_GREEN),
                "a", self.createKey, enabled=not locked, atRight=hint,
            ),
            c_menu_item(
                text_color(TXT_SSH_KEY_IMPORT, en_color.BRIGHT_GREEN),
                "i", self.importPublicKey, enabled=not locked, atRight=hint,
            ),
            c_menu_item(
                TXT_AUTH_KEYS_MENU, "authkeys", menu_user_authorized_keys(),
                data=self._mData,
                atRight=TXT_AUTH_KEYS_COUNT_SHORT.format(count=authorized_key_count(user.userName)),
            ),
            c_menu_title_label(TXT_SSH_KEY_MANAGED),
        ]
        if not user.keys:
            items.append(c_menu_item(TXT_SSH_USER_NO_KEYS))
        else:
            fields = {
                "name": TableField(TXT_SSH_USER_KEY_COLUMN, max_width=48),
                "type": TableField(TXT_SSH_KEY_TYPE),
                "state": TableField(
                    TXT_SSH_USER_KEY_STATE_COLUMN,
                    on_done=lambda value, formatted: text_color(
                        formatted,
                        en_color.BRIGHT_GREEN if value == TXT_INCLUDED else en_color.BRIGHT_BLACK,
                    ),
                ),
            }
            key_rows: list[tuple[str, str, str]] = []
            for key in user.keys:
                key_ok, pair, _ = ssh_key_bundle.read_managed_key_pair(user.userName, key.fileName)
                key_type = TXT_SSH_KEY_TYPE_UNKNOWN
                if key_ok and pair is not None:
                    key_type = TXT_SSH_KEY_TYPE_PAIR if pair[1] else TXT_SSH_KEY_TYPE_PUBLIC
                key_rows.append((
                    key.fileName, key_type, TXT_INCLUDED if key.included else TXT_NOT_INCLUDED,
                ))
            heading, *rows = render_table_rows(key_rows, fields).rows
            items.append(c_menu_item(text_color(heading, en_color.BRIGHT_CYAN)))
            for index, (key, row) in enumerate(zip(user.keys, rows, strict=True)):
                items.append(c_menu_item(
                    row, str(index), menu_user_key_edit(), data=sshMenu_data(user, key),
                ))

        items.extend([
            None,
            c_menu_item(text_color(TXT_MENU2_TITLE_10, en_color.BRIGHT_YELLOW), "u", self.updateUserSSH),
        ])
        return items

    def _access_items(self) -> list[c_menu_item | None]:
        user = self._mData.selectedUser
        username = user.userName
        control = self._managed_control()
        is_root = username == "root"
        items: list[c_menu_item | None] = [c_menu_title_label(TXT_SSH_USER_LOGIN_SECTION)]
        if is_root:
            items.extend([
                c_menu_item(text_color(TXT_ROOT_PROTECTED, en_color.BRIGHT_YELLOW)),
                c_menu_item(text_color(TXT_ROOT_SSH_POLICY, en_color.CYAN)),
            ])
        else:
            items.append(c_menu_item(
                TXT_USER_ACCESS_MENU, "plg", menu_user_access_policy(),
                data=self._mData, atRight=self._access_summary(username),
            ))
        items.append(c_menu_item(TXT_TOTP_MENU, "totp", menu_user_totp(), data=self._mData))

        state = password_state(username)
        password_locked = control.field_locked(FIELD_PASSWORD_STATE)
        password_hint = TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if password_locked else ""
        items.append(c_menu_item(TXT_MENU2_TITLE_09, "p", self.pwdUser, atRight=self._password_label(state)))
        if state.locked is True:
            items.append(c_menu_item(
                text_color(TXT_USER_PWD_UNLOCK, en_color.BRIGHT_YELLOW), "punlock",
                self.unlockUserPassword, enabled=not password_locked, atRight=password_hint,
            ))
        elif state.has_password is True:
            if authorized_key_count(username) > 0:
                items.append(c_menu_item(
                    text_color(TXT_USER_PWD_LOCK_ACTION, en_color.BRIGHT_GREEN), "plock",
                    self.lockUserPassword, enabled=not password_locked, atRight=password_hint,
                ))
            else:
                items.append(c_menu_item(text_color(TXT_USER_PWD_LOCK_NO_KEY, en_color.BRIGHT_BLACK)))
        elif state.has_password is False:
            items.append(c_menu_item(text_color(TXT_USER_PWD_NO_HASH, en_color.BRIGHT_BLACK)))

        if sshMng.userUsesBash(username):
            items.append(c_menu_item(text_color(TXT_MENU2_TITLE_55, en_color.BRIGHT_BLACK)))
        elif not is_root:
            shell_locked = control.field_locked(FIELD_SHELL)
            items.append(c_menu_item(
                text_color(TXT_MENU2_TITLE_50, en_color.BRIGHT_YELLOW), "bash",
                self.setBashShell, enabled=not shell_locked,
                atRight=TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if shell_locked else "",
            ))

        items.extend([
            c_menu_title_label(TXT_SSH_USER_PERMISSIONS_SECTION),
            self._group_item(group_summary_or_none(username)),
        ])
        if is_root:
            return items

        is_sudoer = user.isSudoer
        privilege_locked = control.field_locked(FIELD_PRIVILEGE)
        privilege_hint = TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if privilege_locked else ""
        items.append(c_menu_item(
            text_color(
                TXT_MENU2_TITLE_12 if is_sudoer else TXT_MENU2_TITLE_13,
                en_color.BRIGHT_RED if is_sudoer else en_color.BRIGHT_GREEN,
            ),
            "srm" if is_sudoer else "sudo",
            self.removeSudo if is_sudoer else self.addSudo,
            enabled=not privilege_locked, atRight=privilege_hint,
        ))

        dialout = self.checkUserTty()
        dialout_locked = control.field_locked(FIELD_DIALOUT)
        items.append(c_menu_item(
            text_color(
                TXT_MENU2_TITLE_19 if dialout else TXT_MENU2_TITLE_22,
                en_color.BRIGHT_RED if dialout else en_color.BRIGHT_GREEN,
            ),
            "tty", self.removeUserDialout if dialout else self.addUserDialout,
            enabled=not dialout_locked,
            atRight=TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if dialout_locked else "",
        ))

        no_password = user.hasSudoNoPasswd
        if no_password or is_sudoer:
            items.append(c_menu_item(
                text_color(TXT_MENU2_TITLE_28 if no_password else TXT_MENU2_TITLE_29, en_color.BRIGHT_YELLOW),
                "spwd", self.removeSudoNoPasswd if no_password else self.addSudoNoPasswd,
                enabled=not privilege_locked, atRight=privilege_hint,
            ))
        else:
            items.append(c_menu_item(text_color(TXT_MENU2_TITLE_29_not_available, en_color.BRIGHT_BLACK)))
        return items

    def _account_items(self) -> list[c_menu_item | None]:
        if self._mData.selectedUser.userName == "root":
            return [self._mail_item()]
        return [
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_MENU, "template", menu_user_template_preview(),
                data=self._mData, atRight=TXT_IDENTITY_TEMPLATE_READ_ONLY,
            ),
            self._profile_item(),
            self._mail_item(),
            None,
            self._delete_item(),
        ]

    def _after_account(self, result: onSelReturn, _item: c_menu_item) -> None:
        # Keep the existing parent transition after profile changes and deletion.
        if self._profile_changed or not userExists(self._mData.selectedUser.userName):
            result.endMenu = True

    def setBashShell(self,selItem:c_menu_item) -> onSelReturn:
        if (blocked:=self._managed_guard(FIELD_SHELL)):
            return blocked
        username=self._mData.selectedUser.userName
        if username == "root":
            return TXT_ROOT_PROTECTED
        current=sshMng.getUserShell(username) or TXT_MENU2_TITLE_49
        if not confirm(TXT_MENU2_TITLE_51.format(user=username,shell=current)):
            return None
        cls()
        print(TXT_MENU2_TITLE_52.format(user=username))
        error=sshMng.setUserShell(username, "/bin/bash")
        if error:
            print(TXT_MENU2_TITLE_54.format(error=error))
        else:
            print(TXT_MENU2_TITLE_53.format(user=username))
        anyKey()
        return None

    def checkUserTty(self) -> bool:
        """Otestuje jestli má uživatel přístup k tty, tzn sériový port, UART atd.  
        Testuje se přímo existencí uživatele v systémové skupině `dialout`.

        Returns:
            bool: True if user has tty permissions, False otherwise.
        """
        import grp,pwd
        user=self._mData.selectedUser.userName
        try:
            user_groups = [g.gr_name for g in grp.getgrall() if user in g.gr_mem]
            primary_gid = pwd.getpwnam(user).pw_gid
            primary_group = grp.getgrgid(primary_gid).gr_name
            user_groups.append(primary_group)
            return 'dialout' in user_groups
        except KeyError:
            # User not found in system
            return False
    
    def addUserDialout(self,selItem:c_menu_item) -> onSelReturn:
        """Přidá uživatele do skupiny dialout."""
        if (blocked:=self._managed_guard(FIELD_DIALOUT)):
            return blocked
        import subprocess
        user = self._mData.selectedUser.userName
        if user == "root":
            return TXT_ROOT_PROTECTED
        print (f"{TXT_MENU2_TITLE_23} - {user}")
        try:
            subprocess.run(['usermod', '-aG', 'dialout', user], check=True)
        except subprocess.CalledProcessError as e:
            return f"{TXT_MENU2_TITLE_25} - {user}: {e}"
       
        print(f"{TXT_MENU2_TITLE_24} - {user}")
        anyKey()
        return None
    
    def removeUserDialout(self,selItem:c_menu_item) -> onSelReturn:
        """Odebere uživatele ze skupiny dialout, včetně případů, kdy je dialout primární skupinou."""
        if (blocked:=self._managed_guard(FIELD_DIALOUT)):
            return blocked
        import grp, pwd, subprocess

        user = self._mData.selectedUser.userName
        if user == "root":
            return TXT_ROOT_PROTECTED
        print(f"{TXT_MENU2_TITLE_20} - {user}")
        try:
            # Získání seznamu skupin uživatele
            current_groups = [g.gr_name for g in grp.getgrall() if user in g.gr_mem]
            primary_gid = pwd.getpwnam(user).pw_gid
            primary_group = grp.getgrgid(primary_gid).gr_name

            # Pokud je dialout primární skupinou, změnit ji na jinou (např. users)
            if primary_group == 'dialout':
                print(TXT_MENU2_TITLE_27.format(user=user))
                subprocess.run(['usermod', '-g', 'users', user], check=True)
                primary_group = 'users'  # Aktualizace primární skupiny

            # Aktualizace sekundárních skupin (bez dialout)
            new_groups = [g for g in set(current_groups) if g != 'dialout']
            subprocess.run(['usermod', '-G', ','.join(new_groups), user], check=True)

        except Exception as e:
            return f"{TXT_MENU2_TITLE_26} - {user}: {e}"

        print(f"{TXT_MENU2_TITLE_21} - {user}")
        anyKey()
        return None
    
    def createKey(self,selItem:c_menu_item) -> onSelReturn:
        """
        Create a new managed SSH key pair.
        """
        if (blocked:=self._managed_guard(FIELD_AUTHORIZED_KEYS)):
            return blocked
        return self._mData.selectedUser.createCerKey()

    def importPublicKey(self,selItem:c_menu_item) -> onSelReturn:
        """Import an existing public key into SSH Manager without a private key."""
        if (blocked:=self._managed_guard(FIELD_AUTHORIZED_KEYS)):
            return blocked
        return sshMng.import_certificate(self._mData.selectedUser.userName)

    def deleteKey(self,selItem:c_menu_item) -> onSelReturn:
        """
        Delete a key.
        """
        if (blocked:=self._managed_guard(FIELD_AUTHORIZED_KEYS)):
            return blocked
        x=self._selectedItem
        if x is None:
            return "Select a key first"
        if not isinstance(x,c_menu_item):
            return "Invalid selection"
        if not isinstance(x.data,sshMenu_data):
            return "Invalid selection"
        if confirm(f"Delete key {x.data.selectedKey.fileName} from user {x.data.selectedKey.userName}"):
            if (e:=x.data.selectedKey.delKey()):
                return e
            print("Key deleted")
            anyKey()
            return None
        return None
            
    def pwdUser(self,selItem:c_menu_item) -> onSelReturn:
        """
        Change user password.
        """
        if terminal_restricted(self._mData.selectedUser.userName):
            return TXT_SMB_PROFILE_TERMINAL_BLOCKED
        return change_system_password(self._mData.selectedUser.userName)
    
    def lockUserPassword(self,selItem:c_menu_item) -> onSelReturn:
        """Lock Unix password authentication while preserving SSH keys."""
        if (blocked:=self._managed_guard(FIELD_PASSWORD_STATE)):
            return blocked
        username=self._mData.selectedUser.userName
        if authorized_key_count(username) < 1:
            return TXT_USER_PWD_LOCK_NO_KEY
        if username == "root":
            from .security_policy import fallback_admins
            if not fallback_admins():
                return TXT_USER_PWD_ROOT_FALLBACK
        if not confirm(TXT_USER_PWD_LOCK_CONFIRM.format(user=username)):
            return None
        error=sshMng.lockSystemUserPwd(username)
        if error:
            return error
        return onSelReturn().okRet(TXT_USER_PWD_LOCKED.format(user=username))

    def unlockUserPassword(self,selItem:c_menu_item) -> onSelReturn:
        """Unlock the existing Unix password hash."""
        if (blocked:=self._managed_guard(FIELD_PASSWORD_STATE)):
            return blocked
        username=self._mData.selectedUser.userName
        if not confirm(TXT_USER_PWD_UNLOCK_CONFIRM.format(user=username)):
            return None
        error=sshMng.unlockSystemUserPwd(username)
        if error:
            return error
        return onSelReturn().okRet(TXT_USER_PWD_UNLOCKED.format(user=username))

    def updateUserSSH(self,selItem:c_menu_item) -> onSelReturn:
        """
        Update user SSH directory.
        """
        cls()
        if terminal_restricted(self._mData.selectedUser.userName):
            return TXT_SMB_PROFILE_TERMINAL_BLOCKED
        print(TXT_MENU2_TITLE_14)
        from libs.JBLibs.systemUserManager import sshMng
        x=sshMng.repairSshFile(self._mData.selectedUser.userName)
        if x:
            print(x)
        else:
            print(TXT_MENU2_TITLE_11)
        anyKey()
        return None
    
    def removeSudo(self,selItem:c_menu_item) -> onSelReturn:
        """
        Remove sudo permissions from user.
        """
        if (blocked:=self._managed_guard(FIELD_PRIVILEGE)):
            return blocked
        if self._mData.selectedUser.userName == "root":
            return TXT_ROOT_PROTECTED
        cls()
        print(f"{TXT_MENU2_TITLE_16} {self._mData.selectedUser.userName}")
        from libs.JBLibs.systemUserManager import sshMng
        if (e:=sshMng.remove_sudo_privileges(self._mData.selectedUser.userName)):
            print(e)
        else:
            self._mData.selectedUser.enforceSudoNoPasswd(enable=False)
            print(TXT_MENU2_TITLE_15)
        anyKey()
        return None
    
    def addSudo(self,selItem:c_menu_item) -> onSelReturn:
        """
        Add sudo permissions to user.
        """
        if (blocked:=self._managed_guard(FIELD_PRIVILEGE)):
            return blocked
        if self._mData.selectedUser.userName == "root":
            return TXT_ROOT_PROTECTED
        cls()
        print(f"{TXT_MENU2_TITLE_17} {self._mData.selectedUser.userName}")
        from libs.JBLibs.systemUserManager import sshMng
        if (e:=sshMng.add_sudo_privileges(self._mData.selectedUser.userName)):
            print(e)
        else:
            print(TXT_MENU2_TITLE_18)
        anyKey()
        return None
    
    def removeSudoNoPasswd(self,selItem:c_menu_item) -> onSelReturn:
        """
        Disable sudo without password for user.
        """
        if (blocked:=self._managed_guard(FIELD_PRIVILEGE)):
            return blocked
        if self._mData.selectedUser.userName == "root":
            return TXT_ROOT_PROTECTED
        cls()
        print(f"{TXT_MENU2_TITLE_32} {self._mData.selectedUser.userName} (NOPASSWD)")
        if(e:=self._mData.selectedUser.enforceSudoNoPasswd(enable=False)):
            print(e)
        else:
            print(TXT_MENU2_TITLE_33)        
        anyKey()
        return None
    
    def addSudoNoPasswd(self,selItem:c_menu_item) -> onSelReturn:
        """
        Enable sudo without password for user.
        """
        if (blocked:=self._managed_guard(FIELD_PRIVILEGE)):
            return blocked
        if self._mData.selectedUser.userName == "root":
            return TXT_ROOT_PROTECTED
        cls()
        print(f"{TXT_MENU2_TITLE_34} {self._mData.selectedUser.userName} (NOPASSWD)")
        if(e:=self._mData.selectedUser.enforceSudoNoPasswd(enable=True)):
            print(e)
        else:
            print(TXT_MENU2_TITLE_35)
        anyKey()
        return None
    
