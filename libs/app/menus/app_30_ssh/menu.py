from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item,c_menu_block_items,c_menu_title_label,onSelReturn
from .ssh_menu import ssh_menu,getSshManager,sshMenu_data
from .menu_user_edit import menu_user_edit
from .menu_user_groups import group_summary_or_none, group_summary_short
from .menu_admin_security import menu_admin_security
from libs.app.menu_network_lists import network_lists_menu_item
from .hub_provider import HUB_PROVIDER_KEY, hub_collect

from libs.JBLibs.helper import getLogger
from libs.JBLibs.ssh_security import authorized_key_count
log = getLogger(__name__)

_MENU_NAME_:str = TXT_MAIN_NAME
_HUB_PROVIDER_KEY_ = HUB_PROVIDER_KEY

# ******* SSH    MANAGER   MENU    *******
class menu (ssh_menu):
    _VERSION_: str = "1.5.1"

    choiceBack=None
    choiceQuit=None
    ESC_is_quit=True      
        
    def onShowMenu(self):
        """
        Show the main menu.
        """        
        u=getSshManager(True)
            
        self._setAppHeader(TXT_TITLE_01,"",
            c_menu_block_items([
                (TXT_TITLE_02      ,str(len(u)) ),
            ])
        )
        
        self.menu=[
            c_menu_item(TXT_ADMIN_MENU, "sec", menu_admin_security()),
            network_lists_menu_item(),
            None,
            c_menu_title_label(TXT_TITLE_03),
        ]
        
        c=0
        for ux in u:
            self.menu.append(c_menu_item(
                ux.userName,
                str(c),
                menu_user_edit(),
                None,
                sshMenu_data(ux),
                atRight=TXT_SSH_USER_KEY_SUMMARY.format(
                    role=TXT_MENU_01 if ux.hasSudo else TXT_MENU_00,
                    managed=ux.keyCount,
                    authorized=authorized_key_count(ux.userName),
                ) + " | " + group_summary_short(group_summary_or_none(ux.userName))
            ))
            c+=1
        
        self.menu.extend([
            None,
            c_menu_item(TXT_TITLE_04,"make",self.createSysUser),
        ])
        
    def createSysUser(self,selItem:c_menu_item) -> onSelReturn:
        """
        Create a new system user.
        """
        from libs.JBLibs.systemUserManager import sshMng
        return sshMng.createSysUser()

