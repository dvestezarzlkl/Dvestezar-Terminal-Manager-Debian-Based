from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item,c_menu_block_items,c_menu_title_label,onSelReturn
from libs.JBLibs.table import TableField, render_table_rows
from .ssh_menu import ssh_menu,getSshManager,sshMenu_data
from .menu_user_edit import menu_user_edit
from .menu_user_smb_only import menu_user_smb_only
from .user_smb_profile import profile_table_label
from libs.app.user_access_profiles import LocalProfileError, load_profiles
from libs.JBLibs import samba_passdb as samba
from .menu_user_samba import create_system_user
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

    idleExitSafe = True
    _VERSION_: str = "1.5.13"

    choiceBack=None
    choiceQuit=None
    ESC_is_quit=True      
        
    def onShowMenu(self) -> None:
        """
        Show the main menu.
        """        
        users = list(getSshManager(True))
            
        self._setAppHeader(TXT_TITLE_01,"",
            c_menu_block_items([
                (TXT_TITLE_02, str(len(users))),
            ])
        )
        
        self.menu=[
            c_menu_item(TXT_ADMIN_MENU, "sec", menu_admin_security()),
            network_lists_menu_item(),
            None,
            c_menu_title_label(TXT_TITLE_03),
        ]
        
        fields = {
            "user": TableField(TXT_USER_TABLE_USER),
            "primary": TableField(TXT_USER_TABLE_PRIMARY),
            "groups": TableField(TXT_USER_TABLE_GROUPS, align="right"),
            "profile": TableField(TXT_SMB_PROFILE_LABEL),
            "sudo": TableField(TXT_USER_TABLE_SUDO, align="right"),
            "managed": TableField(TXT_USER_TABLE_MANAGED, align="right"),
            "authorized": TableField(TXT_USER_TABLE_AUTH, align="right"),
        }
        data: list[tuple[str, ...]] = []
        try:
            profiles = load_profiles()
        except LocalProfileError:
            profiles = None
        backend, samba_uids = samba.list_account_uids()
        for user in users:
            groups = group_summary_or_none(user.userName)
            name = user.userName if user.userName.isprintable() else repr(user.userName)
            data.append((
                name,
                primary_group_name_label(groups),
                supplementary_count_label(groups),
                profile_table_label(
                    user.userName, groups.uid if groups else None, profiles, backend, samba_uids,
                ),
                "Y" if user.hasSudo else "N",
                str(user.keyCount),
                str(authorized_key_count(user.userName)),
            ))

        if users:
            rendered = render_table_rows(data, fields)
            heading, *rows = rendered.rows
            self.menu.extend([
                c_menu_item(text_color(heading, color=en_color.BRIGHT_BLACK)),
                c_menu_item(text_color("-" * rendered.max_row_width, color=en_color.BRIGHT_BLACK)),
            ])
            for idx, (user, row) in enumerate(zip(users, rows, strict=True)):
                restricted = user.userName != "root" and (profiles is None or user.userName in profiles)
                self.menu.append(c_menu_item(
                    row, str(idx), menu_user_smb_only() if restricted else menu_user_edit(),
                    data=sshMenu_data(user),
                ))
            self.menu.extend(
                c_menu_item(text_color(line, color=en_color.BRIGHT_BLACK))
                for line in TXT_USER_TABLE_LEGEND
            )
        
        self.menu.extend([
            None,
            c_menu_item(TXT_TITLE_04,"make",self.createSysUser),
        ])
        
    def createSysUser(self,selItem:c_menu_item) -> onSelReturn:
        """
        Create a new system user.
        """
        return create_system_user()

