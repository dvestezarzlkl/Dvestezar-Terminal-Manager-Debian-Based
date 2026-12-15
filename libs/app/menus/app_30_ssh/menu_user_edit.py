from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item,c_menu_block_items,c_menu_title_label,onSelReturn
from .ssh_menu import ssh_menu,sshMenu_data
from .menu_user_key_edit import menu_user_key_edit
from .menu_user_authorized_keys import menu_user_authorized_keys
from .menu_user_login_history import (
    LOGIN_HISTORY_LIMIT,
    menu_user_login_history,
)
from .menu_user_template_preview import menu_user_template_preview
from .menu_user_groups import (
    menu_user_groups, group_summary_or_none, primary_group_label,
    supplementary_count_label,
)
from .menu_user_totp import menu_user_totp
from .menu_user_samba import (
    menu_user_samba, samba_status_label, change_system_password, delete_system_user,
)
from .menu_user_access_policy import menu_user_access_policy
from libs.JBLibs.input import confirm,anyKey,get_input
from libs.app import mail_hlp,user_contact,ssh_key_bundle
from libs.app.managed_user_profile_control import (
    FIELD_AUTHORIZED_KEYS,
    FIELD_DIALOUT,
    FIELD_PASSWORD_STATE,
    FIELD_PRIVILEGE,
    FIELD_SHELL,
    managed_profile_control,
)
from libs.JBLibs.term import cls
from libs.JBLibs.term import text_color,en_color
from libs.JBLibs.systemUserManager import sshMng
from libs.JBLibs.ssh_security import authorized_key_count,password_state
from .user_access_policy import (
    MODE_ANY,
    MODE_CIDR,
    MODE_INHERIT,
    MODE_OFF,
    UserAccessPolicyError,
    load_policy as load_user_access_policy,
)

from libs.JBLibs.helper import getLogger,loadLng
log = getLogger(__name__)

_MENU_NAME_:str = TXT_MAIN_NAME

# cspell:ignore dialout,usermod,tty,uart

# ******* SSH    MANAGER   MENU    *******
class menu_user_edit (ssh_menu):
    def _managed_control(self):
        return managed_profile_control(self._mData.selectedUser.userName)

    def _managed_guard(self, field: str):
        control = self._managed_control()
        if not control.field_locked(field):
            return None
        return TXT_IDENTITY_TEMPLATE_MANAGED_FIELD_LOCKED.format(
            mode=control.mode,
            profile=control.profile_key or TXT_IDENTITY_TEMPLATE_HUB_NONE,
            revision=control.revision,
        )

    choiceBack=None
    choiceQuit=None
    ESC_is_quit=True      
        
    
        
    def onShowMenu(self):
        
        self._mData.selectedUser.refresh()
        username=self._mData.selectedUser.userName
        managed_key_count=self._mData.selectedUser.keyCount
        active_key_count=authorized_key_count(username)
        managed_control=self._managed_control()
        groups=group_summary_or_none(username)

        t=TXT_MENU2_TITLE_01 + " (" + ( TXT_MENU_01 if self._mData.selectedUser.hasSudo else TXT_MENU_00 ) + ")"
        managed_cl=en_color.GREEN if managed_key_count>0 else en_color.BRIGHT_BLACK
        active_cl=en_color.GREEN if active_key_count>0 else en_color.BRIGHT_BLACK
        recipient=user_contact.get_user_email(username)
        shell=sshMng.getUserShell(self._mData.selectedUser.userName)
        shell_is_bash=sshMng.userUsesBash(self._mData.selectedUser.userName)
        shell_color=en_color.GREEN if shell_is_bash else en_color.BRIGHT_RED
        unix_pwd_state=password_state(self._mData.selectedUser.userName)
        try:
            ssh_access_policy=load_user_access_policy(
                self._mData.selectedUser.userName
            )
            mode_labels={
                MODE_INHERIT: TXT_USER_ACCESS_MODE_INHERIT,
                MODE_OFF: TXT_USER_ACCESS_MODE_OFF,
                MODE_ANY: TXT_USER_ACCESS_MODE_ANY,
                MODE_CIDR: TXT_USER_ACCESS_MODE_CIDR,
            }
            ssh_access_policy_label=TXT_USER_ACCESS_SHORT_SUMMARY.format(
                password=mode_labels.get(
                    ssh_access_policy.password.mode,
                    ssh_access_policy.password.mode,
                ),
                key=mode_labels.get(
                    ssh_access_policy.public_key.mode,
                    ssh_access_policy.public_key.mode,
                ),
            )
        except UserAccessPolicyError:
            ssh_access_policy_label=TXT_ADMIN_UNKNOWN
        if unix_pwd_state.locked is True:
            unix_pwd_label=TXT_USER_PWD_LOCK
            unix_pwd_color=en_color.GREEN
        elif unix_pwd_state.has_password is True:
            unix_pwd_label=TXT_USER_PWD_SET
            unix_pwd_color=en_color.YELLOW
        elif unix_pwd_state.has_password is False:
            unix_pwd_label=TXT_USER_PWD_NONE
            unix_pwd_color=en_color.GREEN
        else:
            unix_pwd_label=TXT_USER_PWD_NA
            unix_pwd_color=en_color.BRIGHT_BLACK
        self._setAppHeader(t,"",
            c_menu_block_items([
                ( text_color(TXT_SSH_KEY_MANAGED,color=managed_cl), text_color(str(managed_key_count),color=managed_cl) ),
                ( text_color(TXT_SSH_KEY_AUTHORIZED,color=active_cl), text_color(str(active_key_count),color=active_cl) ),
                ( TXT_MENU2_TITLE_40, recipient or TXT_MENU2_TITLE_41 ),
                ( TXT_MENU2_TITLE_48, text_color(shell or TXT_MENU2_TITLE_49, color=shell_color) ),
                ( TXT_USER_PWD_STATE, text_color(unix_pwd_label, color=unix_pwd_color) ),
                ( TXT_GROUPS_PRIMARY, primary_group_label(groups) ),
                ( TXT_GROUPS_SUPPLEMENTARY, supplementary_count_label(groups) ),
            ]),
            self._mData.selectedUser.userName
        )
        
        self.menu=[
            c_menu_title_label(TXT_TITLE_055),
        ]
        if managed_control.authoritative:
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
        
        c=0
        for k in self._mData.selectedUser.keys:
            key_ok,key_pair,_=ssh_key_bundle.read_managed_key_pair(username,k.fileName)
            if key_ok and key_pair is not None:
                key_kind=TXT_SSH_KEY_TYPE_PAIR if key_pair[1] else TXT_SSH_KEY_TYPE_PUBLIC
            else:
                key_kind=TXT_SSH_KEY_TYPE_UNKNOWN
            key_status=text_color(
                TXT_INCLUDED if k.included else TXT_NOT_INCLUDED,
                color=en_color.GREEN if k.included else en_color.BRIGHT_RED,
            )
            self.menu.append(c_menu_item(
                k.fileName,
                str(c),
                menu_user_key_edit(),
                None,
                sshMenu_data(
                    self._mData.selectedUser,
                    k
                ),
                atRight=f"{key_kind}, {key_status}"
            ))
            c+=1

        self.menu.append(c_menu_item(
            TXT_AUTH_KEYS_MENU,
            "authkeys",
            menu_user_authorized_keys(),
            data=self._mData,
            atRight=TXT_AUTH_KEYS_COUNT_SHORT.format(count=active_key_count),
        ))

        self.menu.append(c_menu_title_label(TXT_TITLE_05))
        self.menu.append(c_menu_item(
            TXT_LOGIN_HISTORY_MENU,
            "logins",
            menu_user_login_history(),
            data=self._mData,
            atRight=TXT_LOGIN_HISTORY_LAST.format(
                count=LOGIN_HISTORY_LIMIT,
            ),
        ))
        self.menu.append(c_menu_item(
            TXT_GROUPS_MENU,
            "groups",
            menu_user_groups(),
            data=self._mData,
            atRight=supplementary_count_label(groups),
        ))
        if username != "root":
            self.menu.append(c_menu_item(
                TXT_IDENTITY_TEMPLATE_MENU,
                "template",
                menu_user_template_preview(),
                data=self._mData,
                atRight=TXT_IDENTITY_TEMPLATE_READ_ONLY,
            ))
        self.menu.append(c_menu_item(
            TXT_TOTP_MENU,
            "totp",
            menu_user_totp(),
            data=self._mData,
        ))
        is_root = self._mData.selectedUser.userName == "root"
        if is_root:
            self.menu.append(c_menu_item(
                text_color(TXT_ROOT_PROTECTED, color=en_color.YELLOW)
            ))
            self.menu.append(c_menu_item(
                text_color(TXT_ROOT_SSH_POLICY, color=en_color.CYAN)
            ))
        else:
            if self._mData.selectedUser.isSudoer:
                self.menu.append(c_menu_item(
                    text_color(TXT_MENU2_TITLE_12, color=en_color.RED),
                    "srm",
                    self.removeSudo,
                    enabled=not managed_control.field_locked(FIELD_PRIVILEGE),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_PRIVILEGE) else ""),
                ))
            else:
                self.menu.append(c_menu_item(
                    text_color(TXT_MENU2_TITLE_13, color=en_color.GREEN),
                    "sudo",
                    self.addSudo,
                    enabled=not managed_control.field_locked(FIELD_PRIVILEGE),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_PRIVILEGE) else ""),
                ))

            if self.checkUserTty():
                self.menu.append(c_menu_item(
                    text_color(TXT_MENU2_TITLE_19, color=en_color.RED),
                    "tty",
                    self.removeUserDialout,
                    enabled=not managed_control.field_locked(FIELD_DIALOUT),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_DIALOUT) else ""),
                ))
            else:
                self.menu.append(c_menu_item(
                    text_color(TXT_MENU2_TITLE_22, color=en_color.GREEN),
                    "tty",
                    self.addUserDialout,
                    enabled=not managed_control.field_locked(FIELD_DIALOUT),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_DIALOUT) else ""),
                ))

            if self._mData.selectedUser.hasSudoNoPasswd:
                self.menu.append(c_menu_item(
                    text_color(TXT_MENU2_TITLE_28, color=en_color.YELLOW),
                    "spwd",
                    self.removeSudoNoPasswd,
                    enabled=not managed_control.field_locked(FIELD_PRIVILEGE),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_PRIVILEGE) else ""),
                ))
            elif self._mData.selectedUser.isSudoer:
                self.menu.append(c_menu_item(
                    text_color(TXT_MENU2_TITLE_29, color=en_color.GREEN),
                    "spwd",
                    self.addSudoNoPasswd,
                    enabled=not managed_control.field_locked(FIELD_PRIVILEGE),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_PRIVILEGE) else ""),
                ))
            else:
                self.menu.append(c_menu_item(
                    text_color(
                        TXT_MENU2_TITLE_29_not_available,
                        color=en_color.BRIGHT_BLACK
                    )
                ))

            self.menu.append(c_menu_item(
                TXT_USER_ACCESS_MENU,
                "plg",
                menu_user_access_policy(),
                data=self._mData,
                atRight=ssh_access_policy_label,
            ))
        
        if shell_is_bash:
            self.menu.append(c_menu_item(text_color(TXT_MENU2_TITLE_55,color=en_color.BRIGHT_BLACK)))
        else:
            self.menu.append(c_menu_item(text_color(TXT_MENU2_TITLE_50,color=en_color.YELLOW),"bash",self.setBashShell,enabled=not managed_control.field_locked(FIELD_SHELL),atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_SHELL) else "")))

        self.menu.append(None)
        self.menu.append(c_menu_item(
            text_color(TXT_MENU2_TITLE_03, color=en_color.GREEN),
            "a",
            self.createKey,
            enabled=not managed_control.field_locked(FIELD_AUTHORIZED_KEYS),
            atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_AUTHORIZED_KEYS) else ""),
        ))
        self.menu.append(c_menu_item(
            text_color(TXT_SSH_KEY_IMPORT, color=en_color.GREEN),
            "i",
            self.importPublicKey,
            enabled=not managed_control.field_locked(FIELD_AUTHORIZED_KEYS),
            atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_AUTHORIZED_KEYS) else ""),
        ))
        if not is_root:
            self.menu.append(c_menu_item(
                text_color(TXT_MENU2_TITLE_08, color=en_color.RED),
                "d",
                self.deleteUser
            ))
        self.menu.append(c_menu_item(TXT_MENU2_TITLE_09, "p", self.pwdUser))
        self.menu.append(c_menu_item(
            TXT_SAMBA_MENU, "smb", menu_user_samba(), data=self._mData,
            atRight=samba_status_label(username),
        ))
        if unix_pwd_state.locked is True:
            self.menu.append(c_menu_item(
                text_color(TXT_USER_PWD_UNLOCK, color=en_color.YELLOW),
                "punlock",
                self.unlockUserPassword,
                enabled=not managed_control.field_locked(FIELD_PASSWORD_STATE),
                atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_PASSWORD_STATE) else ""),
            ))
        elif unix_pwd_state.has_password is True:
            if active_key_count > 0:
                self.menu.append(c_menu_item(
                    text_color(TXT_USER_PWD_LOCK_ACTION, color=en_color.GREEN),
                    "plock",
                    self.lockUserPassword,
                    enabled=not managed_control.field_locked(FIELD_PASSWORD_STATE),
                    atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if managed_control.field_locked(FIELD_PASSWORD_STATE) else ""),
                ))
            else:
                self.menu.append(c_menu_item(
                    text_color(TXT_USER_PWD_LOCK_NO_KEY, color=en_color.BRIGHT_BLACK)
                ))
        elif unix_pwd_state.has_password is False:
            self.menu.append(c_menu_item(
                text_color(TXT_USER_PWD_NO_HASH, color=en_color.BRIGHT_BLACK)
            ))
        self.menu.extend([
            c_menu_item(TXT_MENU2_TITLE_42, "mail", self.setUserMail),
            c_menu_item(
                text_color(TXT_MENU2_TITLE_10, color=en_color.YELLOW),
                "u",
                self.updateUserSSH
            ),
        ])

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


    def pwdUser(self,selItem:c_menu_item) -> onSelReturn:
        """
        Change user password.
        """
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
    
