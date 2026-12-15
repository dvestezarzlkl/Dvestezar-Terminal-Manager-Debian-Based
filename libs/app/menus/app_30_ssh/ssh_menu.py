from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.app.appHelper import menu as menuX
from libs.JBLibs.c_menu import c_menu_block_items
from libs.JBLibs.ssh_security import get_ssh_ports
from libs.JBLibs.systemUserManager import sshUsers,sshUser,listKeyRow

_sshManager = None


def ssh_port_label() -> str:
    ports = get_ssh_ports()
    return ", ".join(str(port) for port in ports) if ports else TXT_ADMIN_UNKNOWN


class ssh_menu(menuX):
    _mData :'sshMenu_data' = None
    appTitle:str = TXT_MAIN_NAME
    titleDisableURL:bool = True
    titleDisableSSLStatus:bool = True
    titleShowMyIP:bool = True
    titleShowTime:bool = True
    titleShowSshPort:bool = True

    def _setAppHeader(
        self,
        menuName="",
        menuTitle="",
        subItems=None,
        systemUser=None,
        port=None,
        breadCrumbs=None,
        instanceTitle=None,
    ) -> None:
        items = c_menu_block_items([
            (TXT_SSH_PORT, ssh_port_label()),
        ] if self.titleShowSshPort else [])
        if subItems:
            items.extend(subItems)
        return super()._setAppHeader(
            menuName,
            menuTitle,
            items,
            systemUser,
            port,
            breadCrumbs,
            instanceTitle,
        )

class sshMenu_data:
    selectedUser:sshUser=None
    selectedKey:listKeyRow = None
    
    def __init__(self,selectedUser:str=None,selectedKey:str=None):
        self.selectedUser = selectedUser
        self.selectedKey = selectedKey
    
def getSshManager(refresh:bool=False)->sshUsers:    
    global _sshManager
    if _sshManager is None or refresh:
        _sshManager = sshUsers()
    return _sshManager