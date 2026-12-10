from __future__ import annotations

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, c_menu_title_label
from libs.JBLibs.input import anyKey
from libs.JBLibs.term import cls, en_color, text_color

from libs.app.identity_user_template import (
    IdentityUserTemplateError,
    export_user_template,
)
from .ssh_menu import ssh_menu


def _yes_no(value: object) -> str:
    if value is True:
        return TXT_ADMIN_YES
    if value is False:
        return TXT_ADMIN_NO
    return TXT_ADMIN_UNKNOWN


class menu_user_template_preview(ssh_menu):
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def _export(self):
        username = self._mData.selectedUser.userName
        try:
            return export_user_template(username)
        except IdentityUserTemplateError as exc:
            self._export_error = type(exc).__name__
            return None

    def onShowMenu(self):
        username = self._mData.selectedUser.userName
        exported = self._export()

        if exported is None:
            self._setAppHeader(
                TXT_IDENTITY_TEMPLATE_TITLE,
                "",
                c_menu_block_items([
                    (TXT_IDENTITY_TEMPLATE_USER, username),
                    (
                        TXT_IDENTITY_TEMPLATE_STATE,
                        text_color(
                            TXT_IDENTITY_TEMPLATE_UNAVAILABLE,
                            color=en_color.BRIGHT_RED,
                        ),
                    ),
                ]),
                username,
            )
            self.menu = [
                c_menu_title_label(TXT_IDENTITY_TEMPLATE_SECTION),
                c_menu_item(
                    text_color(
                        TXT_IDENTITY_TEMPLATE_EXPORT_ERROR.format(
                            error=getattr(
                                self,
                                "_export_error",
                                TXT_ADMIN_UNKNOWN,
                            ),
                        ),
                        color=en_color.BRIGHT_RED,
                    ),
                    enabled=False,
                ),
            ]
            return

        operation = exported.document["targets"][0]["operations"][0]
        params = operation["params"]
        keys = params["ssh"]["authorized_keys"]["keys"]
        access = params["ssh"]["access"]
        portable_text = (
            TXT_IDENTITY_TEMPLATE_PORTABLE
            if exported.portable
            else TXT_IDENTITY_TEMPLATE_NOT_PORTABLE
        )
        portable_color = (
            en_color.GREEN if exported.portable else en_color.YELLOW
        )

        self._setAppHeader(
            TXT_IDENTITY_TEMPLATE_TITLE,
            "",
            c_menu_block_items([
                (TXT_IDENTITY_TEMPLATE_USER, username),
                (
                    TXT_IDENTITY_TEMPLATE_STATE,
                    text_color(
                        portable_text,
                        color=portable_color,
                    ),
                ),
                (
                    TXT_IDENTITY_TEMPLATE_WARNINGS,
                    str(len(exported.warnings)),
                ),
                (
                    TXT_IDENTITY_TEMPLATE_BINDING,
                    TXT_IDENTITY_TEMPLATE_BINDING_REQUIRED,
                ),
            ]),
            username,
        )

        self.menu = [
            c_menu_title_label(TXT_IDENTITY_TEMPLATE_SECTION),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_SUDO,
                enabled=False,
                atRight=_yes_no(params["privilege"]["sudo"]),
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_NOPASSWD,
                enabled=False,
                atRight=_yes_no(
                    params["privilege"]["sudo_nopasswd_managed"]
                ),
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_DIALOUT,
                enabled=False,
                atRight=_yes_no(params["privilege"]["dialout"]),
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_PASSWORD,
                enabled=False,
                atRight=TXT_IDENTITY_TEMPLATE_PASSWORD_STATE.format(
                    has_hash=_yes_no(params["password"]["has_password"]),
                    locked=_yes_no(params["password"]["locked"]),
                ),
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_TOTP,
                enabled=False,
                atRight=params["totp"]["mode"],
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_PASSWORD_ACCESS,
                enabled=False,
                atRight=access["password"]["mode"],
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_KEY_ACCESS,
                enabled=False,
                atRight=access["public_key"]["mode"],
            ),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_KEYS,
                enabled=False,
                atRight=str(len(keys)),
            ),
        ]

        if exported.warnings:
            self.menu.append(
                c_menu_title_label(TXT_IDENTITY_TEMPLATE_WARNING_SECTION)
            )
            for warning in exported.warnings:
                self.menu.append(
                    c_menu_item(
                        text_color(warning, color=en_color.YELLOW),
                        enabled=False,
                    )
                )

        self.menu.extend([
            c_menu_title_label(TXT_IDENTITY_TEMPLATE_ACTIONS),
            c_menu_item(
                TXT_IDENTITY_TEMPLATE_SHOW_JSON,
                "json",
                self.showJson,
                data=exported,
            ),
        ])

    def showJson(self, selItem: c_menu_item):
        exported = getattr(selItem, "data", None)
        if exported is None:
            return TXT_IDENTITY_TEMPLATE_UNAVAILABLE
        cls()
        print(TXT_IDENTITY_TEMPLATE_JSON_TITLE)
        print()
        print(exported.to_json(), end="")
        anyKey()
        return None
