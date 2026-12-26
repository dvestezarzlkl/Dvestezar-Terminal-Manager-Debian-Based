from __future__ import annotations

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, c_menu_title_label
from libs.JBLibs.ssh_login_history import SshLoginEvent, get_ssh_login_history
from libs.JBLibs.term import en_color, text_color

from .ssh_menu import ssh_menu


LOGIN_HISTORY_LIMIT = 10


def format_login_source(event: SshLoginEvent) -> str:
    source = event.source_ip
    if ":" in source:
        source = f"[{source}]"
    if event.source_port is not None:
        source = f"{source}:{event.source_port}"
    return source


def format_login_method(event: SshLoginEvent) -> str:
    labels = {
        "publickey": TXT_LOGIN_HISTORY_METHOD_PUBLICKEY,
        "password": TXT_LOGIN_HISTORY_METHOD_PASSWORD,
        "keyboard-interactive": TXT_LOGIN_HISTORY_METHOD_INTERACTIVE,
        "hostbased": TXT_LOGIN_HISTORY_METHOD_HOSTBASED,
        "gssapi": TXT_LOGIN_HISTORY_METHOD_GSSAPI,
    }
    return labels.get(event.method, event.method or TXT_ADMIN_UNKNOWN)


class menu_user_login_history(ssh_menu):

    idleExitSafe = True
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def onShowMenu(self):
        username = self._mData.selectedUser.userName
        events = get_ssh_login_history(
            username,
            limit=LOGIN_HISTORY_LIMIT,
        )

        self._setAppHeader(
            TXT_LOGIN_HISTORY_TITLE,
            "",
            c_menu_block_items([
                (TXT_LOGIN_HISTORY_USER, username),
                (
                    TXT_LOGIN_HISTORY_SHOWN,
                    TXT_LOGIN_HISTORY_SHOWN_VALUE.format(
                        count=len(events),
                        limit=LOGIN_HISTORY_LIMIT,
                    ),
                ),
            ]),
            username,
        )

        self.menu = [
            c_menu_title_label(TXT_LOGIN_HISTORY_SECTION),
        ]
        if not events:
            self.menu.append(
                c_menu_item(
                    text_color(
                        TXT_LOGIN_HISTORY_NONE,
                        color=en_color.BRIGHT_BLACK,
                    ),
                    enabled=False,
                )
            )
            return

        for event in events:
            timestamp = event.timestamp.astimezone().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            source = format_login_source(event)
            method = format_login_method(event)
            self.menu.append(
                c_menu_item(
                    timestamp,
                    enabled=False,
                    atRight=TXT_LOGIN_HISTORY_ROW_RIGHT.format(
                        source=source,
                        method=method,
                    ),
                )
            )
