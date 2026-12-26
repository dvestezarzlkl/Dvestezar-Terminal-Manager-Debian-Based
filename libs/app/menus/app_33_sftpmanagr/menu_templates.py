from __future__ import annotations

import os
from typing import Optional

from .lng.default import *
from libs.JBLibs.helper import loadLng

loadLng()

from libs.JBLibs.c_menu import c_menu, c_menu_item, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey, confirm, get_input, select, selectDir, select_item
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import text_color, en_color

from .sftp_template_hlp import (
    add_template_mountpoint,
    assign_template,
    assigned_templates,
    create_template,
    create_template_from_user,
    delete_template,
    delete_template_mountpoint,
    find_template,
    list_template_mounts,
    list_templates,
    rename_template,
    set_template_mountpoint_label,
    set_template_mountpoint_path,
    template_in_use,
    template_users,
    unassign_template,
)


_TEMPLATE_NAME_FIELD = TableField(
    TXT_SFTP_TABLE_TEMPLATE, max_width=32,
    on_done=lambda _, value: text_color(value, en_color.YELLOW),
)


class m_mountpoint_templates(c_menu):

    idleExitSafe = True
    ESC_is_quit = True

    def __init__(self, mainMenu) -> None:
        super().__init__()
        self.mainMenu = mainMenu
        self.cfg = mainMenu.cfg

    def onEnterMenu(self) -> None:
        self.cfg = self.mainMenu.cfg

    def onShowMenu(self) -> None:
        templates = list_templates(self.cfg)
        self.title = self.mainMenu.basicTitle(
            add=TXT_SFTP_MENU_SECTION_TEMPLATES,
            username=None,
        )
        self.menu = [
            c_menu_title_label(text_color(TXT_SFTP_MENU_TEMPLATES_TITLE, en_color.CYAN)),
            c_menu_item(
                text_color(TXT_SFTP_MENU_TEMPLATE_CREATE, en_color.BRIGHT_GREEN),
                "n",
                self.create_empty,
            ),
            c_menu_item(
                text_color(TXT_SFTP_MENU_TEMPLATE_CREATE_FROM_USER, en_color.BRIGHT_GREEN),
                "c",
                self.create_from_user,
            ),
            None,
        ]
        if not templates:
            return

        data: list[tuple[str, int, int]] = []
        for name, template in templates:
            mounts = template.get("mounts", {})
            count = len(mounts) if isinstance(mounts, dict) else 0
            data.append((name, count, len(template_users(self.cfg, name))))

        fields = {
            "template": _TEMPLATE_NAME_FIELD,
            "mounts": TableField(TXT_SFTP_TABLE_MOUNTS, "int", align="right"),
            "users": TableField(TXT_SFTP_TABLE_TEMPLATE_USERS, "int", align="right"),
        }
        heading, *rows = render_table_rows(data, fields).rows
        self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_BLACK)))
        for idx, ((name, _), row) in enumerate(zip(templates, rows, strict=True), start=1):
            self.menu.append(c_menu_item(row, str(idx), m_mountpoint_template(name, self.mainMenu)))

    def _read_template_name(self, prompt: str) -> Optional[str]:
        return get_input(
            prompt,
            rgx=r"^[a-zA-Z0-9._\-]+$",
            maxLen=64,
            errTx=TXT_SFTP_MENU_TEMPLATE_INVALID_NAME,
        )

    def create_empty(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        name = self._read_template_name(TXT_SFTP_MENU_TEMPLATE_ENTER_NAME)
        if not name:
            return onSelReturn().errRet(TXT_SFTP_MENU_OPERATION_CANCELLED)
        if not create_template(self.cfg, name):
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_CREATE_FAILED.format(name=name))
        self.mainMenu.changed = True
        return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_CREATED.format(name=name))

    def create_from_user(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        users = [
            user.get("sftpuser")
            for user in self.cfg.get("users", [])
            if isinstance(user, dict) and isinstance(user.get("sftpuser"), str)
        ]
        if not users:
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_NO_USERS)
        options = [
            select_item(username, str(idx), username)
            for idx, username in enumerate(users, start=1)
        ]
        selected = select(TXT_SFTP_MENU_TEMPLATE_SELECT_SOURCE_USER, options)
        if not selected or selected.item is None:
            return onSelReturn().errRet(TXT_SFTP_MENU_OPERATION_CANCELLED)
        username = selected.item.data
        name = self._read_template_name(
            TXT_SFTP_MENU_TEMPLATE_ENTER_NAME_FROM_USER.format(username=username)
        )
        if not name:
            return onSelReturn().errRet(TXT_SFTP_MENU_OPERATION_CANCELLED)
        ok, count = create_template_from_user(self.cfg, name, username)
        if not ok:
            return onSelReturn().errRet(
                TXT_SFTP_MENU_TEMPLATE_CREATE_FROM_USER_FAILED.format(username=username)
            )
        self.mainMenu.changed = True
        return onSelReturn(
            ok=TXT_SFTP_MENU_TEMPLATE_CREATED_FROM_USER.format(
                name=name,
                username=username,
                count=count,
            )
        )


class m_mountpoint_template(c_menu):

    idleExitSafe = True
    ESC_is_quit = True

    def __init__(self, template_name: str, mainMenu) -> None:
        super().__init__()
        self.template_name = template_name
        self.mainMenu = mainMenu
        self.cfg = mainMenu.cfg

    def onEnterMenu(self) -> None:
        self.cfg = self.mainMenu.cfg

    def onShowMenu(self) -> None:
        template = find_template(self.cfg, self.template_name)
        if template is None:
            self.menu = [c_menu_title_label(text_color(TXT_SFTP_MENU_TEMPLATE_NOT_FOUND, en_color.BRIGHT_RED))]
            return
        self.title = self.mainMenu.basicTitle(
            add=TXT_SFTP_MENU_SECTION_TEMPLATE_DETAIL.format(name=self.template_name),
            username=None,
        )
        users = template_users(self.cfg, self.template_name)
        in_use = template_in_use(self.cfg, self.template_name)
        self.menu = [
            c_menu_title_label(
                text_color(
                    TXT_SFTP_MENU_TEMPLATE_DETAIL_TITLE.format(name=self.template_name),
                    en_color.CYAN,
                )
            ),
            c_menu_item(
                text_color(TXT_SFTP_MENU_TEMPLATE_ADD_MOUNTPOINT, en_color.BRIGHT_GREEN),
                "a",
                self.add_mountpoint,
            ),
            c_menu_item(
                text_color(TXT_SFTP_MENU_TEMPLATE_RENAME, en_color.BRIGHT_YELLOW),
                "r",
                self.rename_this_template,
            ),
            c_menu_item(
                text_color(TXT_SFTP_MENU_TEMPLATE_USERS, en_color.BRIGHT_CYAN),
                "u",
                m_template_users(self.template_name, self.mainMenu),
                atRight=TXT_SFTP_MENU_QTY.format(count=len(users)),
            ),
            c_menu_item(
                text_color(
                    TXT_SFTP_MENU_TEMPLATE_DELETE_BLOCKED if in_use else TXT_SFTP_MENU_TEMPLATE_DELETE,
                    en_color.BRIGHT_RED,
                ),
                "d",
                self.delete_this_template,
                enabled=not in_use,
            ),
            None,
        ]
        mounts = list_template_mounts(self.cfg, self.template_name)
        if not mounts:
            return

        data = [
            (str(row.get("label", mount_id)), str(row.get("path", "")), mount_id)
            for mount_id, row in mounts
        ]
        fields = {
            "alias": TableField(
                TXT_SFTP_TABLE_ALIAS, max_width=22,
                on_done=lambda _, value: text_color(value, en_color.YELLOW),
            ),
            "path": TableField(
                TXT_SFTP_TABLE_PATH, max_width=40,
                on_done=lambda _, value: text_color(value, en_color.MAGENTA),
            ),
            "id": TableField(TXT_SFTP_TABLE_MOUNT_ID, max_width=36),
        }
        heading, *rows = render_table_rows(data, fields).rows
        self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_BLACK)))
        for idx, ((mount_id, _), row) in enumerate(zip(mounts, rows, strict=True), start=1):
            self.menu.append(c_menu_item(row, str(idx), self.modify_mountpoint, data=mount_id))

    def _header(self, label: str, target: str) -> None:
        print(TXT_SFTP_MENU_TEMPLATE_MOUNTPOINT_HEADER.format(name=self.template_name))
        print(TXT_SFTP_MENU_MOUNTPOINT_NAME.format(label=label))
        print(TXT_SFTP_MENU_MOUNTPOINT_TARGET.format(target=target))
        print("*" * 40)
        print()

    def add_mountpoint(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        label = get_input(
            TXT_SFTP_MENU_ENTER_MOUNTPOINT_NAME,
            rgx=r"^[a-zA-Z0-9_\-]+$",
            maxLen=32,
            errTx=TXT_SFTP_MENU_INVALID_MOUNTPOINT_NAME,
        )
        if not label:
            return onSelReturn().errRet(TXT_SFTP_MENU_NO_MOUNTPOINT_NAME)
        target = selectDir("/", TXT_SFTP_MENU_SELECT_MOUNTPOINT_PATH)
        if not target:
            return onSelReturn().errRet(TXT_SFTP_MENU_NO_MOUNTPOINT_PATH)
        target = str(target)
        mount_id = add_template_mountpoint(self.cfg, self.template_name, label, target)
        if mount_id is None:
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_MOUNTPOINT_ADD_FAILED)
        self.mainMenu.changed = True
        return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_MOUNTPOINT_ADDED)

    def modify_mountpoint(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        mount_id = selItem.data
        row = dict(list_template_mounts(self.cfg, self.template_name)).get(mount_id)
        if not isinstance(row, dict):
            return onSelReturn().errRet(TXT_SFTP_MENU_MOUNTPOINT_NOT_FOUND)
        label = str(row.get("label", mount_id))
        path = str(row.get("path", ""))
        options = [
            select_item(TXT_SFTP_MENU_TEMPLATE_CHANGE_LABEL, "L", "L"),
            select_item(TXT_SFTP_MENU_CHANGE_MOUNTPOINT_PATH, "P", "P"),
            select_item(text_color(TXT_SFTP_MENU_DELETE_MOUNTPOINT, en_color.BRIGHT_RED), "D", "D"),
        ]
        selected = select(TXT_SFTP_MENU_SELECT_MOUNTPOINT_ACTION.format(label=label), options)
        if not selected or selected.item is None:
            return onSelReturn().errRet(TXT_SFTP_MENU_NO_ACTION)
        action = selected.item.data
        if action == "D":
            if not confirm(TXT_SFTP_MENU_REMOVE_MOUNTPOINT_CONFIRM.format(label=label)):
                return onSelReturn().errRet(TXT_SFTP_MENU_CANCELLED)
            if not delete_template_mountpoint(self.cfg, self.template_name, mount_id):
                return onSelReturn().errRet(TXT_SFTP_MENU_MOUNTPOINT_NOT_FOUND)
            self.mainMenu.changed = True
            return onSelReturn(ok=TXT_SFTP_MENU_MOUNTPOINT_REMOVED)
        if action == "L":
            new_label = get_input(
                TXT_SFTP_MENU_TEMPLATE_ENTER_NEW_LABEL.format(label=label),
                rgx=r"^[a-zA-Z0-9_\-]+$",
                maxLen=32,
                errTx=TXT_SFTP_MENU_INVALID_MOUNTPOINT_NAME,
            )
            if not new_label:
                return onSelReturn().errRet(TXT_SFTP_MENU_OPERATION_CANCELLED)
            if not set_template_mountpoint_label(self.cfg, self.template_name, mount_id, new_label):
                return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_MOUNTPOINT_UPDATE_FAILED)
            self.mainMenu.changed = True
            return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_LABEL_UPDATED.format(label=new_label))
        start_path = path if os.path.isdir(path) else "/"
        target = selectDir(
            start_path,
            TXT_SFTP_MENU_SELECT_NEW_MOUNTPOINT_PATH.format(path=path),
        )
        if not target:
            return onSelReturn().errRet(TXT_SFTP_MENU_NO_MOUNTPOINT_PATH)
        target = str(target)
        if target == path:
            return onSelReturn(ok=TXT_SFTP_MENU_MOUNTPOINT_PATH_UNCHANGED)
        if not set_template_mountpoint_path(self.cfg, self.template_name, mount_id, target):
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_MOUNTPOINT_UPDATE_FAILED)
        self.mainMenu.changed = True
        return onSelReturn(ok=TXT_SFTP_MENU_MOUNTPOINT_PATH_UPDATED.format(path=target))

    def rename_this_template(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        old_name = self.template_name
        name = get_input(
            TXT_SFTP_MENU_TEMPLATE_ENTER_NEW_NAME.format(name=old_name),
            rgx=r"^[a-zA-Z0-9._\-]+$",
            maxLen=64,
            errTx=TXT_SFTP_MENU_TEMPLATE_INVALID_NAME,
        )
        if not name:
            return onSelReturn().errRet(TXT_SFTP_MENU_OPERATION_CANCELLED)
        if name == old_name:
            return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_NAME_UNCHANGED)
        if not rename_template(self.cfg, old_name, name):
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_RENAME_FAILED.format(name=name))
        self.template_name = name
        self.mainMenu.changed = True
        return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_RENAMED.format(old=old_name, name=name))

    def delete_this_template(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        if template_in_use(self.cfg, self.template_name):
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_DELETE_IN_USE)
        if not confirm(TXT_SFTP_MENU_TEMPLATE_DELETE_CONFIRM.format(name=self.template_name)):
            return onSelReturn().errRet(TXT_SFTP_MENU_CANCELLED)
        if not delete_template(self.cfg, self.template_name):
            if template_in_use(self.cfg, self.template_name):
                return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_DELETE_IN_USE)
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_NOT_FOUND)
        self.mainMenu.changed = True
        return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_DELETED.format(name=self.template_name), endMenu=True)


class m_template_users(c_menu):
    """Navigate from a template to the existing SFTP user management menu."""

    idleExitSafe = True

    ESC_is_quit = True

    def __init__(self, template_name: str, mainMenu) -> None:
        super().__init__()
        self.template_name = template_name
        self.mainMenu = mainMenu

    def onShowMenu(self) -> None:
        cfg = self.mainMenu.cfg
        self.title = self.mainMenu.basicTitle(
            add=TXT_SFTP_MENU_TEMPLATE_USERS_TITLE.format(name=self.template_name),
            username=None,
        )
        users = template_users(cfg, self.template_name)
        self.menu = [
            c_menu_title_label(text_color(
                TXT_SFTP_MENU_TEMPLATE_USERS_TITLE.format(name=self.template_name), en_color.CYAN
            )),
        ]
        if not users:
            self.menu.append(c_menu_title_label(TXT_SFTP_MENU_TEMPLATE_USERS_NONE))
        for idx, username in enumerate(users, start=1):
            self.menu.append(c_menu_item(
                text_color(username, en_color.YELLOW),
                str(idx),
                self.mainMenu.user_menu(username),
            ))


class m_user_templates(c_menu):

    idleExitSafe = True
    ESC_is_quit = True

    def __init__(self, username: str, mainMenu) -> None:
        super().__init__()
        self.username = username
        self.mainMenu = mainMenu
        self.cfg = mainMenu.cfg

    def onEnterMenu(self) -> None:
        self.cfg = self.mainMenu.cfg

    def onShowMenu(self) -> None:
        assigned = set(assigned_templates(self.cfg, self.username))
        self.title = self.mainMenu.basicTitle(
            add=TXT_SFTP_MENU_SECTION_USER_TEMPLATES,
            username=self.username,
        )
        self.menu = [
            c_menu_title_label(
                text_color(
                    TXT_SFTP_MENU_USER_TEMPLATES_TITLE.format(username=self.username),
                    en_color.CYAN,
                )
            )
        ]
        templates = list_templates(self.cfg)
        if not templates:
            self.menu.append(c_menu_title_label(TXT_SFTP_MENU_TEMPLATE_NONE))
            return
        fields = {
            "template": _TEMPLATE_NAME_FIELD,
            "assignment": TableField(TXT_SFTP_TABLE_TEMPLATE_ASSIGNMENT),
        }
        data = [
            (name, TXT_SFTP_MENU_TEMPLATE_ASSIGNED if name in assigned else TXT_SFTP_MENU_TEMPLATE_NOT_ASSIGNED)
            for name, _ in templates
        ]
        heading, *rows = render_table_rows(data, fields).rows
        self.menu.append(c_menu_item(text_color(heading, en_color.BRIGHT_BLACK)))
        for idx, ((name, _), row) in enumerate(zip(templates, rows, strict=True), start=1):
            self.menu.append(c_menu_item(row, str(idx), self.toggle_template, data=name))

    def toggle_template(self, selItem: c_menu_item) -> Optional[onSelReturn]:
        name = selItem.data
        assigned = name in assigned_templates(self.cfg, self.username)
        if assigned:
            if not confirm(
                TXT_SFTP_MENU_TEMPLATE_UNASSIGN_CONFIRM.format(
                    template=name,
                    username=self.username,
                )
            ):
                return onSelReturn().errRet(TXT_SFTP_MENU_CANCELLED)
            if not unassign_template(self.cfg, self.username, name):
                return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_ASSIGN_FAILED)
            self.mainMenu.changed = True
            return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_UNASSIGNED.format(name=name))
        if not assign_template(self.cfg, self.username, name):
            return onSelReturn().errRet(TXT_SFTP_MENU_TEMPLATE_ASSIGN_FAILED)
        self.mainMenu.changed = True
        return onSelReturn(ok=TXT_SFTP_MENU_TEMPLATE_ASSIGNED_OK.format(name=name))
