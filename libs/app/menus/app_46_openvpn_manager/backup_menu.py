"""Local 7z archive manager for a single verified OpenVPN server."""

from __future__ import annotations

from pathlib import Path
from subprocess import SubprocessError

from libs.JBLibs.c_menu import c_menu_block_items, c_menu_item, onSelReturn
from libs.JBLibs.helper import loadLng
from libs.JBLibs.input import get_input, get_pwd, select, select_item
from libs.JBLibs.table import TableField, render_table_rows
from libs.JBLibs.term import en_color, get_terminal_size, print_processing_status, text_color
from libs.app import cfg
from libs.app.runtime_lock import runtime_operation
from .backup import BackupError, InstanceBackups
from .issuance_files import PendingIssuanceError
from .lng.default import *


loadLng()

_REASONS = {
    "revocation": TXT_VPN_BK_REVOKED, "counters": TXT_VPN_BK_COUNTERS, "protected": TXT_VPN_BK_PROTECTED,
    "reservation": TXT_VPN_BK_RESERVATION, "changed": TXT_VPN_BK_CHANGED, "unsafe": TXT_VPN_BK_UNSAFE,
    "manifest": TXT_VPN_BK_INVALID, "integrity": TXT_VPN_BK_INVALID, "instance": TXT_VPN_BK_INSTANCE,
    "rollback": TXT_VPN_BK_ROLLBACK, "size": TXT_VPN_BK_SIZE_LIMIT, "incomplete": TXT_VPN_BK_FAILED,
    "password": TXT_VPN_BK_PASS, "confirmation": TXT_VPN_BK_EXACT,
}


def _items(vault: InstanceBackups) -> list[c_menu_item | select_item | None]:
    paths = vault.archives()
    items: list[c_menu_item | select_item | None] = []
    if paths:
        data = [(path.name, (path.stat().st_size + 1023) // 1024) for path in paths]
        fields = {"archive": TableField(TXT_VPN_BK_FILE, max_width=60),
                  "size": TableField(TXT_VPN_BK_SIZE, "int", max_width=16)}
        width = get_terminal_size(fallback=(120, 45)).columns
        heading, *rows = render_table_rows(data, fields, max_width=max(40, width - 10)).rows
        items.append(c_menu_item(text_color(heading, en_color.BRIGHT_CYAN), still=True))
        items.extend(select_item(row, str(i), path) for i, (row, path) in enumerate(zip(rows, paths, strict=True), 1))
    else:
        items.append(c_menu_item(TXT_VPN_BK_EMPTY, still=True))
    items.append(select_item(text_color(TXT_VPN_BK_CREATE, en_color.BRIGHT_GREEN), "n", still=True))
    return items


def _password(prompt: str) -> str | None:
    return get_pwd(prompt, regExpStr=r"^[^\r\n\x00]+$", minLen=12, maxLen=128)


def _type(prompt: str, expected: str, context: str) -> str | None:
    return get_input(prompt, rgx=lambda value: value == expected, maxLen=len(expected), clearScreen=True,
                     titleNote=context + "\n" + text_color(expected, en_color.BRIGHT_YELLOW), errTx=TXT_VPN_BK_EXACT)


def _entry(vault: InstanceBackups, path: Path) -> onSelReturn:
    header = c_menu_block_items([TXT_VPN_BACKUPS, (TXT_VPN_UNIT_FILE, vault.unit), (TXT_VPN_BK_FILE, path.name)])
    action = select(None, [
        select_item(text_color(TXT_VPN_BK_PREVIEW, en_color.BRIGHT_CYAN), "p"),
        select_item(text_color(TXT_VPN_BK_REMOVE, en_color.BRIGHT_RED), "d"),
    ], title=header, processingText="")
    if action.item is None:
        return onSelReturn()
    if action.item.choice == "d":
        typed = _type(TXT_VPN_BK_CONFIRM_DELETE, path.name, vault.unit)
        if typed is None:
            return onSelReturn()
        vault.delete(path, typed)
        return onSelReturn(ok=TXT_VPN_BK_REMOVED)
    password = _password(TXT_VPN_BK_PASS)
    if password is None:
        return onSelReturn()
    print_processing_status(TXT_VPN_BK_WAIT)
    try:
        with runtime_operation("openvpn-backup-preview"):
            review = vault.preview(path, password)
    except BackupError:
        raise
    except (RuntimeError, SubprocessError):
        return onSelReturn(err=TXT_VPN_BK_INVALID)
    if not review.changes:
        return onSelReturn(ok=TXT_VPN_BK_MATCH)
    header.append((TXT_VPN_BK_FILES, str(review.count)))
    header.append((TXT_VPN_BK_EXTRA, str(review.retained)))
    header.append(("CA SHA-256", review.ca_fingerprint))
    header.append(text_color(TXT_VPN_BK_DIFF, en_color.BRIGHT_CYAN))
    options: list[c_menu_item | select_item | None] = [c_menu_item(name) for name in review.changes]
    options.extend((
        c_menu_item(TXT_VPN_BK_GUARD, still=True),
        select_item(text_color(TXT_VPN_BK_RESTORE.format(count=len(review.changes)),
                               en_color.BRIGHT_YELLOW), "r", still=True),
    ))
    chosen = select(None, options, title=header, itemsOnPage=12, processingText="")
    if chosen.item is None or chosen.item.choice != "r":
        return onSelReturn()
    typed = _type(TXT_VPN_BK_CONFIRM, vault.unit, path.name + "\n" + TXT_VPN_BK_COPY + "\n" + TXT_VPN_BK_GUARD)
    if typed is None:
        return onSelReturn()
    print_processing_status(TXT_VPN_BK_WAIT)
    with runtime_operation("openvpn-restore"):
        safety = vault.restore(review, password, typed)
    return onSelReturn(ok=TXT_VPN_BK_OK.format(count=len(review.changes), name=safety.name))


def backup_dialog(unit: str) -> onSelReturn:
    try:
        vault = InstanceBackups(unit, Path(cfg.BACKUP_DIRECTORY))
        header = c_menu_block_items([text_color(TXT_VPN_BACKUPS, en_color.BRIGHT_CYAN),
                                     (TXT_VPN_UNIT_FILE, unit), (TXT_VPN_BK_LOCATION, str(vault.directory)),
                                     text_color(TXT_VPN_BK_SCOPE, en_color.BRIGHT_YELLOW)])
        selection = select(None, _items(vault), title=header, itemsOnPage=12,
                           refreshItems=lambda: _items(vault), processingText="")
        if selection.item is None:
            return onSelReturn()
        if isinstance(selection.item.data, Path):
            return _entry(vault, selection.item.data)
        if selection.item.choice != "n":
            return onSelReturn()
        password = _password(TXT_VPN_BK_PASS)
        if password is None:
            return onSelReturn()
        repeat = _password(TXT_VPN_BK_REPEAT)
        if repeat is None:
            return onSelReturn()
        if password != repeat:
            return onSelReturn(err=TXT_VPN_BK_MISMATCH)
        print_processing_status(TXT_VPN_BK_WAIT)
        with runtime_operation("openvpn-backup"):
            saved = vault.create(password)
        return onSelReturn(ok=TXT_VPN_BK_SAVED.format(name=str(saved)))
    except BackupError as error:
        return onSelReturn(err=_REASONS.get(str(error), TXT_VPN_BK_FAILED))
    except PendingIssuanceError:
        return onSelReturn(err=TXT_VPN_CA_BUSY)
    except (OSError, ValueError, RuntimeError, SubprocessError):
        return onSelReturn(err=TXT_VPN_BK_FAILED)
