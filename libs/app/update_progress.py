"""Terminal feedback for the manual post-install checks, separate from child logs."""
from __future__ import annotations

import os
import re
import sys
import time
from typing import Callable

from libs.JBLibs.helper import loadLng
from libs.JBLibs.term import en_color, print_processing_status, text_color
from libs.app.lng.default import (
    TXT_UPDATE_HUB_CORE, TXT_UPDATE_HUB_FINISH, TXT_UPDATE_HUB_PHP,
    TXT_UPDATE_HUB_START, TXT_UPDATE_HUB_OK, TXT_UPDATE_HUB_RETRY,
    TXT_UPDATE_VERIFY, TXT_UPDATE_REPAIR, TXT_UPDATE_VERIFIED, TXT_UPDATE_UNVERIFIED,
)


def _message(label: str, color: en_color = en_color.BRIGHT_CYAN) -> None:
    try:
        if sys.stdout.isatty():
            print_processing_status(label, color=color)
        else:
            print(label, flush=True)
    except (OSError, ValueError):
        # A detached terminal must not interrupt verification or receipt delivery.
        pass


def verify(check: Callable[[], bool], *, repair: bool = False) -> bool:
    loadLng()
    _message(TXT_UPDATE_REPAIR if repair else TXT_UPDATE_VERIFY)
    start = time.monotonic()
    ok = check()
    label = TXT_UPDATE_VERIFIED if ok else TXT_UPDATE_UNVERIFIED
    _message(label.format(seconds=time.monotonic() - start),
             en_color.BRIGHT_GREEN if ok else en_color.BRIGHT_YELLOW)
    return ok


def synchronize(sync: Callable[[], int]) -> int:
    loadLng()
    _message(TXT_UPDATE_HUB_START)
    start = time.monotonic()
    result = sync()
    label = TXT_UPDATE_HUB_RETRY if result else TXT_UPDATE_HUB_OK
    _message(label.format(seconds=time.monotonic() - start),
             en_color.BRIGHT_YELLOW if result else en_color.BRIGHT_GREEN)
    return result


def hub_steps(fd: int) -> Callable[[int, int, str], None]:
    """Only the Hub's fixed phase labels and validated provider keys reach the terminal."""
    loadLng()
    labels = {
        "core inventory": TXT_UPDATE_HUB_CORE,
        "php inventory": TXT_UPDATE_HUB_PHP,
        "finalization": TXT_UPDATE_HUB_FINISH,
    }
    start = time.monotonic()

    def progress(step: int, total: int, label: str) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9 ]{0,31}", label):
            return
        message = f"  Hub {step}/{total} · {time.monotonic() - start:.0f} s · {labels.get(label, label)}…"
        try:
            os.write(fd, (text_color(message, color=en_color.BRIGHT_CYAN) + "\n").encode("utf-8"))
        except OSError:
            pass

    return progress
