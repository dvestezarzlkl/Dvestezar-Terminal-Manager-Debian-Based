from .lng.default import *
from libs.JBLibs.helper import loadLng
loadLng()

from libs.JBLibs.c_menu import c_menu_item, c_menu_title_label, onSelReturn
from libs.JBLibs.input import anyKey
from libs.JBLibs.ssh_security import AuthorizedKeyEntry, list_authorized_keys
from libs.JBLibs.term import cls, en_color, text_color

from .ssh_menu import ssh_menu


def _terminal_safe(value: str) -> str:
    """Escape terminal control characters while preserving normal Unicode text."""
    result: list[str] = []
    for char in value:
        code = ord(char)
        if char == "\t":
            result.append("\\t")
        elif code < 32 or code == 127:
            result.append(f"\\x{code:02x}")
        else:
            result.append(char)
    return "".join(result)


class menu_user_authorized_keys(ssh_menu):
    """Read-only view of the effective ~/.ssh/authorized_keys entries."""

    idleExitSafe = True

    choiceBack = None
    choiceQuit = None
    ESC_is_quit = True

    def onShowMenu(self):
        username = self._mData.selectedUser.userName
        entries = list_authorized_keys(username)
        self._setAppHeader(
            TXT_AUTH_KEYS_TITLE,
            "",
            [[TXT_AUTH_KEYS_COUNT, str(len(entries))]],
            username,
        )
        self.menu = [c_menu_title_label(TXT_AUTH_KEYS_SECTION)]
        if not entries:
            self.menu.append(
                c_menu_item(text_color(TXT_AUTH_KEYS_EMPTY, en_color.BRIGHT_BLACK))
            )
            return

        for index, entry in enumerate(entries):
            if entry.valid:
                label = _terminal_safe(
                    f"{entry.key_type} {entry.comment or TXT_AUTH_KEYS_NO_COMMENT}"
                )
                right = entry.fingerprint
            else:
                label = TXT_AUTH_KEYS_INVALID_LINE.format(line=entry.line_no)
                right = TXT_AUTH_KEYS_INVALID
            self.menu.append(
                c_menu_item(
                    label,
                    str(index),
                    self.showEntry,
                    data=entry,
                    atRight=right,
                )
            )

    def showEntry(self, selItem: c_menu_item) -> onSelReturn:
        entry = getattr(selItem, "data", None)
        if not isinstance(entry, AuthorizedKeyEntry):
            return TXT_AUTH_KEYS_INVALID_SELECTION

        cls()
        print(TXT_AUTH_KEYS_DETAIL_TITLE.format(line=entry.line_no))
        print(f"{TXT_AUTH_KEYS_TYPE}: {_terminal_safe(entry.key_type)}")
        print(
            f"{TXT_AUTH_KEYS_FINGERPRINT}: "
            f"{_terminal_safe(entry.fingerprint) if entry.fingerprint else '-'}"
        )
        print(
            f"{TXT_AUTH_KEYS_COMMENT}: "
            f"{_terminal_safe(entry.comment) if entry.comment else '-'}"
        )
        print(
            f"{TXT_AUTH_KEYS_OPTIONS}: "
            f"{_terminal_safe(entry.options) if entry.options else '-'}"
        )
        print(f"{TXT_AUTH_KEYS_VALID}: {TXT_ADMIN_YES if entry.valid else TXT_ADMIN_NO}")
        print()
        print(TXT_AUTH_KEYS_PUBLIC_LINE)
        print(_terminal_safe(entry.line))
        anyKey()
        return None
