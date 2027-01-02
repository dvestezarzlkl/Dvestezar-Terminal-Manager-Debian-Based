"""Headless instance discovery shared by Node-RED menus, Hub and monitoring."""

from __future__ import annotations

import os

from libs.JBLibs.helper import getUserList


def _userListFilter(user: str) -> bool:
    """Keep the established Node-RED Manager instance ownership convention."""
    return os.path.exists(f"/home/{user}/muj-node-config.js")


def getSysUsers() -> list[tuple[int, str]]:
    """Return the same sorted indexed instance users as the interactive menu."""
    return getUserList(_userListFilter, True)
