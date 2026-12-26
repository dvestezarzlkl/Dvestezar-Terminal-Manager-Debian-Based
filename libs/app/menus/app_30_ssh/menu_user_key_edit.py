from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item,c_menu_title_label,onSelReturn
from .ssh_menu import ssh_menu
from libs.JBLibs.systemUserManager import listKeyRow
from libs.JBLibs.term import text_color,en_color,cls
from libs.JBLibs.input import anyKey
from libs.app import ssh_key_bundle,user_contact
from libs.app.managed_user_profile_control import (
    FIELD_AUTHORIZED_KEYS,
    managed_profile_control,
)
from . import ssh_mail_hlp

from libs.JBLibs.helper import getLogger
log = getLogger(__name__)

_MENU_NAME_:str = TXT_MAIN_NAME

# ******* SSH    MANAGER   MENU    *******
class menu_user_key_edit(ssh_menu):

    idleExitSafe = True
    def _managed_guard(self):
        username=self._mData.selectedUser.userName
        control=managed_profile_control(username)
        if not control.field_locked(FIELD_AUTHORIZED_KEYS):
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
        self._mData.selectedKey.check()
        username=self._mData.selectedUser.userName
        key_name=self._mData.selectedKey.fileName
        key_ok,key_pair,_=ssh_key_bundle.read_managed_key_pair(username,key_name)
        has_private=bool(key_ok and key_pair is not None and key_pair[1])
        key_kind=(
            TXT_SSH_KEY_TYPE_PAIR
            if has_private
            else TXT_SSH_KEY_TYPE_PUBLIC if key_ok else TXT_SSH_KEY_TYPE_UNKNOWN
        )

        self._setAppHeader(TXT_MENU3_TITLE_01,"",
            [
                [TXT_MENU3_TITLE_02, TXT_INCLUDED if self._mData.selectedKey.included else TXT_NOT_INCLUDED],
                [TXT_SSH_KEY_TYPE, key_kind],
            ],
            systemUser=username,
            breadCrumbs={
                TXT_MENU3_TITLE_02:self._mData.selectedKey.fileName
            }
        )
        
        control=managed_profile_control(username)
        keys_locked=control.field_locked(FIELD_AUTHORIZED_KEYS)
        self.menu=[
            c_menu_title_label(TXT_TITLE_06),
        ]
        if keys_locked:
            self.menu.append(c_menu_item(
                text_color(
                    TXT_IDENTITY_TEMPLATE_MANAGED_LOCK_NOTICE.format(
                        mode=control.mode,
                        profile=control.profile_key or TXT_IDENTITY_TEMPLATE_HUB_NONE,
                        revision=control.revision,
                    ),
                    color=en_color.YELLOW,
                ),
                enabled=False,
            ))
        
        self.menu.append(c_menu_item(TXT_SSH_KEY_SHOW_PUBLIC,"pub",self.showPublicKey))
        if has_private:
            self.menu.append(c_menu_item(TXT_SSH_KEY_SHOW_PRIVATE,"private",self.showPrivateKey))

        if self._mData.selectedKey.included:
            self.menu.append(c_menu_item(text_color(TXT_MENU2_TITLE_06,color=en_color.RED),"rem",self.remKey,enabled=not keys_locked,atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if keys_locked else "")))
        else:
            self.menu.append(c_menu_item(text_color(TXT_MENU2_TITLE_05,color=en_color.GREEN),"ins",self.insKey,enabled=not keys_locked,atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if keys_locked else "")))
        
        if has_private:
            self.menu.append(c_menu_item(TXT_MENU3_TITLE_03,"mail",self.sendKeyMail))
        self.menu.append(
            c_menu_item(
                text_color(TXT_MENU2_TITLE_04,color=en_color.BRIGHT_RED,bold=True),
                "del",
                self.deleteKey,
                enabled=not keys_locked,
                atRight=(TXT_IDENTITY_TEMPLATE_MANAGED_SHORT if keys_locked else ""),
            )
        )

    def sendKeyMail(self,selItem:c_menu_item) -> onSelReturn:
        username=self._mData.selectedUser.userName
        recipient=user_contact.get_user_email(username)
        if not recipient:
            return TXT_MENU3_TITLE_04
        cls()
        ok,error=ssh_mail_hlp.send_managed_key_by_mail(
            username,
            self._mData.selectedKey.fileName,
            recipient,
        )
        if not ok:
            return error
        print(TXT_MENU3_TITLE_06)
        anyKey()
        return None

    def deleteKey(self,selItem:c_menu_item) -> onSelReturn:
        """
        Delete a key.
        """
        if (blocked:=self._managed_guard()):
            return blocked
        x=self._mData.selectedKey
        if not isinstance(x,listKeyRow):
            return "Invalid selection"
        
        if (e:=x.delMe()):
            return e
        return onSelReturn(endMenu=True)
            
    def insKey(self,selItem:c_menu_item) -> onSelReturn:
        """
        Include a key in authorized_keys.
        """
        if (blocked:=self._managed_guard()):
            return blocked
        x=self._mData.selectedKey
        if not isinstance(x,listKeyRow):
            return "Invalid selection"
        
        if (e:=x.addKey()):
            return e
    
    def remKey(self,selItem:c_menu_item) -> onSelReturn:
        """
        Remove a key from authorized_keys.
        """
        if (blocked:=self._managed_guard()):
            return blocked
        x=self._mData.selectedKey
        if not isinstance(x,listKeyRow):
            return "Invalid selection"
        
        if (e:=x.remKey()):
            return e
    
    def showPublicKey(self,selItem:c_menu_item) -> onSelReturn:
        """Show the managed public key."""
        x=self._mData.selectedKey
        if not isinstance(x,listKeyRow):
            return "Invalid selection"
        return x.showKey()

    def showPrivateKey(self,selItem:c_menu_item) -> onSelReturn:
        """Show the private key only for a managed key pair."""
        x=self._mData.selectedKey
        if not isinstance(x,listKeyRow):
            return "Invalid selection"
        ok,key_pair,_=ssh_key_bundle.read_managed_key_pair(x.userName,x.fileName)
        if not ok or key_pair is None or not key_pair[1]:
            return TXT_SSH_KEY_PRIVATE_UNAVAILABLE
        return x.showCert()
