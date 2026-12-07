"""Headless SSH security acknowledgement command."""
from __future__ import annotations

import sys
from pathlib import Path

from libs.JBLibs.session_ack import SessionAckError, acknowledge_pending


_PENDING = Path("/run/jb_sys_apps/ssh/pending_ack.json")


def main(args: list[str]) -> int:
    if len(args) != 1:
        print("Usage: sys_apps ssh-ack <token>", file=sys.stderr)
        return 2
    try:
        result = acknowledge_pending(
            args[0],
            path=_PENDING,
            require_root=True,
        )
    except SessionAckError as exc:
        print(f"SSH acknowledgement rejected: {exc}", file=sys.stderr)
        return 1
    user = result.authenticated_user or "unknown"
    print(
        f"Fresh SSH session confirmed for {user}; "
        f"rollback window remaining {result.remaining_seconds}s."
    )
    return 0
