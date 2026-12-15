"""Unix group presentation and guarded supplementary membership editor."""
from __future__ import annotations

from dataclasses import dataclass
import grp
import pwd
import re

from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, c_menu_title_label, onSelReturn
from libs.JBLibs.input import confirm, select, select_item
from libs.JBLibs.systemUserManager import (
    SystemUserGroupError,
    ensure_user_group,
    get_user_groups,
    remove_user_group,
)
from libs.JBLibs.sftp.glob import BASE_DIR
from libs.app.managed_user_profile_control import FIELD_GROUPS, managed_profile_control
from libs.app.runtime_lock import RuntimeLockError, runtime_operation
from .ssh_menu import ssh_menu
from .totp_manager import PASSWORD_TOTP_GROUP, TOTP_GROUP


@dataclass(frozen=True)
class UserGroupSummary:
    username: str
    uid: int
    home: str
    primary_name: str
    primary_gid: int
    supplementary: tuple[str, ...]


def read_group_summary(username: str) -> UserGroupSummary:
    """Separate the primary group from JBLibs' complete membership list."""
    try:
        user = pwd.getpwnam(username)
        primary = grp.getgrgid(user.pw_gid)
        supplementary = tuple(sorted({
            name for name in get_user_groups(username)
            if grp.getgrnam(name).gr_gid != user.pw_gid
        }))
        return UserGroupSummary(
            user.pw_name, user.pw_uid, user.pw_dir,
            primary.gr_name, user.pw_gid, supplementary,
        )
    except (KeyError, OSError, SystemUserGroupError) as exc:
        raise SystemUserGroupError(TXT_GROUPS_UNAVAILABLE) from exc


def group_summary_or_none(username: str) -> UserGroupSummary | None:
    try:
        return read_group_summary(username)
    except SystemUserGroupError:
        return None


def _safe_name(name: str) -> str:
    return name if name.isprintable() else repr(name)


def primary_group_name_label(summary: UserGroupSummary | None) -> str:
    """Compact primary group name; unknown is distinct from an empty group."""
    return _safe_name(summary.primary_name) if summary is not None else "?"


def primary_group_label(summary: UserGroupSummary | None) -> str:
    if summary is None:
        return TXT_ADMIN_UNKNOWN
    return f"{_safe_name(summary.primary_name)} ({summary.primary_gid})"


def supplementary_count_label(summary: UserGroupSummary | None) -> str:
    return str(len(summary.supplementary)) if summary is not None else "?"


def group_summary_short(summary: UserGroupSummary | None) -> str:
    return TXT_GROUPS_SHORT.format(
        primary=_safe_name(summary.primary_name) if summary is not None else "?",
        count=supplementary_count_label(summary),
    )


def _group_block_reason(summary: UserGroupSummary) -> str:
    if summary.uid == 0:
        return TXT_GROUPS_ROOT_LOCK
    if managed_profile_control(summary.username).field_locked(FIELD_GROUPS):
        return TXT_GROUPS_MANAGED_LOCK
    # SFTP reconciles its own memberships from mountpoint policy. Do not
    # circumvent it through a generic SSH user screen.
    if summary.home == BASE_DIR or summary.home.startswith(BASE_DIR + "/"):
        return TXT_GROUPS_SFTP_LOCK
    try:
        from ..app_33_sftpmanagr.sftp_manager_hlp import load_config, find_user
        ok, _, config = load_config()
        if (
            not ok or not isinstance(config, dict)
            or not isinstance(config.get("users"), list)
            or any(not isinstance(item, dict) for item in config["users"])
        ):
            return TXT_GROUPS_SFTP_UNKNOWN
        if find_user(config, summary.username) is not None:
            return TXT_GROUPS_SFTP_LOCK
    except Exception:
        return TXT_GROUPS_SFTP_UNKNOWN
    return ""


_PROTECTED_GROUPS = frozenset({
    "root", "sudo", "wheel", "admin", "dialout", TOTP_GROUP, PASSWORD_TOTP_GROUP,
})
_EDITABLE_GROUP_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}[$]?")


def _policy_group(name: str) -> bool:
    return name in _PROTECTED_GROUPS or name.startswith("jb-ssh-")


def _protected_group_ids(catalog) -> set[int]:
    gids = {0, *(group.gr_gid for group in catalog if _policy_group(group.gr_name))}
    # NSS can resolve a named group even when enumeration omits it.
    for name in _PROTECTED_GROUPS:
        try:
            gids.add(grp.getgrnam(name).gr_gid)
        except KeyError:
            pass
    return gids


def _editable_group(
    name: str, gid: int, summary: UserGroupSummary, protected_gids: set[int],
) -> bool:
    return (
        gid != summary.primary_gid and gid not in protected_gids
        and not _policy_group(name)
        and bool(_EDITABLE_GROUP_NAME.fullmatch(name))
    )


def _group_choices(summary: UserGroupSummary, *, add: bool) -> tuple[tuple[str, int], ...]:
    members = set(summary.supplementary)
    catalog = grp.getgrall()
    protected_gids = _protected_group_ids(catalog)
    return tuple(sorted({
        (group.gr_name, group.gr_gid)
        for group in catalog
        if _editable_group(group.gr_name, group.gr_gid, summary, protected_gids)
        and ((group.gr_name not in members) if add else (group.gr_name in members))
    }))


class menu_user_groups(ssh_menu):
    """Inspect primary/supplementary groups; mutate one secondary membership."""
    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def onShowMenu(self):
        username = self._mData.selectedUser.userName
        summary = group_summary_or_none(username)
        self._setAppHeader(
            TXT_GROUPS_MENU, "",
            c_menu_block_items([
                (TXT_GROUPS_PRIMARY, primary_group_label(summary)),
                (TXT_GROUPS_SUPPLEMENTARY, supplementary_count_label(summary)),
            ]),
            username,
        )
        self.menu = [c_menu_title_label(TXT_GROUPS_SUPPLEMENTARY)]
        if summary is None:
            self.menu.append(c_menu_item(TXT_GROUPS_UNAVAILABLE, enabled=False))
            return
        for name in summary.supplementary:
            self.menu.append(c_menu_item(_safe_name(name), enabled=False))
        if not summary.supplementary:
            self.menu.append(c_menu_item(TXT_GROUPS_EMPTY, enabled=False))
        reason = _group_block_reason(summary)
        remove_reason = reason
        if not remove_reason:
            try:
                if not summary.supplementary or not _group_choices(summary, add=False):
                    remove_reason = TXT_GROUPS_NO_CHOICES
            except (OSError, KeyError, SystemUserGroupError):
                remove_reason = TXT_GROUPS_UNAVAILABLE
        self.menu.extend([
            None,
            c_menu_item(TXT_GROUPS_ADD, "a", self.add_group,
                        enabled=not reason, atRight=reason),
            c_menu_item(TXT_GROUPS_REMOVE, "d", self.remove_group,
                        enabled=not remove_reason, atRight=remove_reason),
            c_menu_item(TXT_GROUPS_POLICY_NOTE, enabled=False),
        ])

    def add_group(self, selItem: c_menu_item):
        return self._change_group(add=True)

    def remove_group(self, selItem: c_menu_item):
        return self._change_group(add=False)

    def _change_group(self, *, add: bool):
        username = self._mData.selectedUser.userName
        try:
            before = read_group_summary(username)
            reason = _group_block_reason(before)
            if reason:
                return onSelReturn().errRet(reason)
            choices = _group_choices(before, add=add)
            if not choices:
                return onSelReturn().errRet(TXT_GROUPS_NO_CHOICES)
            selected = select(
                TXT_GROUPS_ADD if add else TXT_GROUPS_REMOVE,
                [select_item(f"{name} ({gid})", data=(name, gid))
                 for name, gid in choices],
                title=TXT_GROUPS_MENU,
                processingText="",
                itemsOnPage=25,
            ).item
            if selected is None:
                return None
            if selected.data not in choices:
                return onSelReturn().errRet(TXT_GROUPS_CHANGED)
            name, gid = selected.data
            message = (TXT_GROUPS_CONFIRM_ADD if add else TXT_GROUPS_CONFIRM_REMOVE)
            if not confirm(message.format(user=username, group=name)):
                return None

            with runtime_operation("ssh.groups"):
                current = read_group_summary(username)
                if current != before:
                    return onSelReturn().errRet(TXT_GROUPS_CHANGED)
                reason = _group_block_reason(current)
                if reason:
                    return onSelReturn().errRet(reason)
                group = grp.getgrnam(name)
                protected_gids = _protected_group_ids(grp.getgrall())
                if group.gr_gid != gid or not _editable_group(
                    name, gid, current, protected_gids,
                ):
                    return onSelReturn().errRet(TXT_GROUPS_CHANGED)
                expected = set(current.supplementary)
                if add:
                    if name in expected:
                        return onSelReturn().errRet(TXT_GROUPS_CHANGED)
                    ensure_user_group(username, name)
                    expected.add(name)
                else:
                    if name not in expected:
                        return onSelReturn().errRet(TXT_GROUPS_CHANGED)
                    remove_user_group(username, name)
                    expected.remove(name)
                after = read_group_summary(username)
                self.menuRecycle = True
                if (
                    after.uid != before.uid or after.home != before.home
                    or after.primary_gid != before.primary_gid
                    or after.primary_name != before.primary_name
                    or set(after.supplementary) != expected
                ):
                    return onSelReturn().errRet(TXT_GROUPS_VERIFY_FAILED)
            return onSelReturn().okRet(TXT_GROUPS_SAVED)
        except (SystemUserGroupError, KeyError, OSError, RuntimeLockError):
            self.menuRecycle = True
            return onSelReturn().errRet(TXT_GROUPS_VERIFY_FAILED)
