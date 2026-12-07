"""Firewall compatibility wrapper around the shared fresh-SSH acknowledgement guard."""
from __future__ import annotations

from pathlib import Path
from typing import Mapping

from libs.JBLibs.session_ack import (
    AckResult,
    SessionAckError,
    SessionInfo,
    acknowledge_pending as _acknowledge_pending,
    clear_pending_ack,
    create_pending_ack as _create_pending_ack,
    current_session_info,
    is_pending_acknowledged,
)


FirewallAckError = SessionAckError


def create_pending_ack(
    path: Path,
    *,
    expires_at: float,
    rollback_unit: str,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> str:
    """Preserve the Firewall Manager ACK API while using JBLibs implementation."""
    return _create_pending_ack(
        path,
        expires_at=expires_at,
        rollback_unit=rollback_unit,
        purpose="firewall",
        env=env,
        now=now,
    )


def acknowledge_pending(
    token: str,
    *,
    path: Path = Path("/run/jb_sys_apps/firewall/pending_ack.json"),
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> AckResult:
    """Preserve the headless sys_apps ufw TOKEN contract."""
    return _acknowledge_pending(
        token,
        path=path,
        env=env,
        now=now,
        require_root=True,
    )
