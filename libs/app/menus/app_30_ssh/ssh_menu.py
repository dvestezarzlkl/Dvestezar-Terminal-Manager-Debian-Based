from math import ceil
from pathlib import Path
from time import time

from .lng.default import * 
from libs.JBLibs.helper import loadLng
loadLng()

from libs.app.appHelper import menu as menuX
from libs.JBLibs.c_menu import c_menu_block_items
from libs.JBLibs.session_ack import (
    build_ssh_ack_commands, current_session_info, is_pending_acknowledged,
    ssh_ack_remote_command,
)
from libs.JBLibs.ssh_security import get_ssh_ports
from libs.JBLibs.systemUserManager import sshUsers,sshUser,listKeyRow
from libs.JBLibs.term import clearRow, en_color, savePos, sleep_ms, text_color

_sshManager = None

AckAuthVariants = tuple[tuple[str, tuple[str, ...]], ...]
SSH_ACK_DEFAULT: AckAuthVariants = (("SSH", ()),)
SSH_ACK_KEY: AckAuthVariants = (("KEY", ("-o", "PreferredAuthentications=publickey")),)
SSH_ACK_PASSWORD_TOTP: AckAuthVariants = ((
    "PWD+TOTP",
    ("-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=keyboard-interactive"),
),)


def wait_ssh_ack(
    username: str,
    token: str,
    expires_at: float,
    *,
    path: Path,
    auth_variants: AckAuthVariants = SSH_ACK_DEFAULT,
    identity_file: str | None = None,
) -> bool:
    """Show commands for the target user's fresh connection and wait for its ACK."""
    remote_args = ("sys_apps", "ssh-ack", token)
    commands = build_ssh_ack_commands(
        username, remote_args, auth_variants=auth_variants, session=current_session_info(),
        identity_file=identity_file,
    )
    if commands:
        terminal = TXT_SSH_ACK_POWERSHELL if identity_file else TXT_SSH_ACK_TERMINAL
        print(TXT_SSH_ACK_COMMANDS.format(user=username, terminal=terminal))
        for label, command in commands:
            print(text_color(label, en_color.BRIGHT_CYAN))
            print(command)
        print()
    print(TXT_SSH_ACK_FALLBACK.format(user=username))
    print(ssh_ack_remote_command(username, remote_args))
    print()
    print(TXT_SSH_ACK_WINDOW.format(seconds=max(0, ceil(expires_at - time()))), flush=True)

    savePos()
    last = None
    while True:
        if is_pending_acknowledged(token, path=path):
            clearRow(1)
            print(TXT_SSH_ACK_RECEIVED)
            return True
        remaining = max(0, ceil(expires_at - time()))
        if remaining <= 0:
            clearRow(1)
            print(TXT_SSH_ACK_TIMEOUT)
            return False
        if remaining != last:
            clearRow(1)
            print(TXT_SSH_ACK_WAIT.format(seconds=remaining), end="", flush=True)
            last = remaining
        sleep_ms(100)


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
