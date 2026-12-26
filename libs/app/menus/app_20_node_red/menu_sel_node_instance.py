from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item,c_menu_title_label
from libs.JBLibs.table import TableField,render_table_rows
from libs.JBLibs.term import text_color,en_color
from libs.app.appHelper import getSysUsers
from .menu_edit_node_instance import menuEdit_edit_nodeInstance
from libs.app.install_instance import install_node_instance
from .nd_menu import nd_menu
from libs.app.c_cfg import cfg_data
from libs.app.instanceHelper import ports,createPortInUseJson
from libs.JBLibs.input import anyKey,confirm
from libs.JBLibs.c_menu import onSelReturn

class menuEdit_select_nodeInstance(nd_menu):

    idleExitSafe = True
    afterMenu = TXT_MENUSEL_AFTERMN
    choiceQuit = False

    def onShowMenu(self) -> None:
        self._setAppHeader(TXT_MENUSEL_TIT)

        self.menu = []
        users = getSysUsers()
        port_numbers: list[int] = []
        port_report: list[list[int | str]] = []
        data: list[tuple[str, str, str, int]] = []
        for _, username in users:
            instance = cfg_data(username)
            port = int(instance.port)
            state = instance.service.status()
            status = str(instance.service.fullStatus(status=state))
            color = en_color.BRIGHT_GREEN if instance.service.running(state) else en_color.BRIGHT_BLACK
            title = text_color(str(instance.title), color, removeInnerColors=True)
            data.append((title, str(instance.system_user), status, port))
            port_numbers.append(port)
            port_report.append([port, username, status])
        ports(port_numbers)
        createPortInUseJson(port_report, self.sslStatus)

        fields = {
            "name": TableField(TXT_MENUSEL_COL_NAME, str, max_width=40),
            "user": TableField(TXT_MENUSEL_COL_USER, max_width=25),
            "status": TableField(TXT_MENUSEL_COL_STATUS),
            "port": TableField(TXT_PORT.capitalize(), align="right"),
        }
        heading, *rows = render_table_rows(data, fields).rows
        self.menu.append(c_menu_title_label(TXT_TITLE_INSTANCE))
        self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_BLACK)))
        for (choice, username), row in zip(users, rows, strict=True):
            self.menu.append(c_menu_item(row, str(choice), menuEdit_edit_nodeInstance(), data=username))

        self.menu.extend([
            c_menu_title_label(TXT_OPT),
            c_menu_item(text_color(TXT_MENU0_INSTALL, en_color.BRIGHT_CYAN),"i",install_node_instance),
            c_menu_item(TXT_MENU0_UPD_SUDO_FL,"usd",self.mn_update_sudoers_file),
            c_menu_item(TXT_MENU0_UPD_SUDO_FL,"hu",self.mn_show_sudoer_help),
        ])
        
    def mn_update_sudoers_file(self,selItem:c_menu_item) -> onSelReturn:
        """
        Update sudoers file for node-red instances
        """
        from libs.app.instanceHelper import update_sudoers_file
        if confirm(TXT_UPDATE_SUDOERS_SURE_QUESTION):
            r = update_sudoers_file()
            if r:
                print(TXT_UPDATE_SUDOERS_FILE_ERROR.format(err=r))
            else:
                print(TXT_UPDATE_SUDOERS_FILE_OK)
            anyKey()
        
    def mn_show_sudoer_help(self,selItem:c_menu_item) -> onSelReturn:
        """
        Show configuration help file
        """
        import os
        from libs.JBLibs.term import cls
        from libs.JBLibs.helper import getAssetsPath
        pth=getAssetsPath(TXT_MENU_SUDOER_HELP_FILE)
        if os.path.exists(pth):
            with open(pth,'r',encoding='utf-8') as f:
                cls()
                print(f.read())
                anyKey()
        else:
            print(TXT_MENU_INSTN_cfg_help_Err)
            anyKey()
