from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item,c_menu_block_items,c_menu_title_label,onSelReturn
from .ssh_menu import ssh_menu,getSshManager,sshMenu_data
from .menu_user_edit import menu_user_edit
from .menu_user_groups import (
    group_summary_or_none, primary_group_name_label, supplementary_count_label,
)
from libs.JBLibs.input import text_color, en_color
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
    _VERSION_: str = "1.5.2"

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
        
        columns = (
            TXT_USER_TABLE_USER, TXT_USER_TABLE_PRIMARY, TXT_USER_TABLE_GROUPS,
            TXT_USER_TABLE_SUDO, TXT_USER_TABLE_MANAGED, TXT_USER_TABLE_AUTH,
        )
        rows = []
        for ux in u:
            groups = group_summary_or_none(ux.userName)
            name = ux.userName if ux.userName.isprintable() else repr(ux.userName)
            rows.append((ux, (
                name, primary_group_name_label(groups), supplementary_count_label(groups),
                "Y" if ux.hasSudo else "N", str(ux.keyCount),
                str(authorized_key_count(ux.userName)),
            )))

        # Same selectable c_menu_item table pattern as Disk Manager. Measure
        # the data once, preserving full account/group names and numeric counts.
        widths = [
            max([len(title)] + [len(cells[i]) for _, cells in rows])
            for i, title in enumerate(columns)
        ]

        def table_row(cells):
            return " | ".join(
                value.ljust(widths[i]) if i < 2 else value.rjust(widths[i])
                for i, value in enumerate(cells)
            )

        if rows:
            header = table_row(columns)
            self.menu.extend([
                c_menu_item(text_color(header, color=en_color.BRIGHT_BLACK)),
                c_menu_item(text_color("-" * len(header), color=en_color.BRIGHT_BLACK)),
            ])
            for idx, (ux, cells) in enumerate(rows):
                self.menu.append(c_menu_item(
                    table_row(cells), str(idx), menu_user_edit(),
                    data=sshMenu_data(ux),
                ))
            self.menu.append(c_menu_item(
                text_color(TXT_USER_TABLE_LEGEND, color=en_color.BRIGHT_BLACK)
            ))
        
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

