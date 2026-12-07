"""Shared Hub persistence for local operator decisions about desired policies."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from .schema import table_identifier
from .settings import HubSettings


_POLICY_KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_REASON = 512


def policy_decision_table_available(cursor: Any, settings: HubSettings) -> bool:
    cursor.execute(
        "SELECT 1 FROM information_schema.tables "
        "WHERE table_schema=%s AND table_name=%s LIMIT 1",
        (settings.database, f"{settings.prefix}policy_host_decisions"),
    )
    return cursor.fetchone() is not None


def _utc_naive(value: datetime | None, fallback: datetime) -> datetime:
    if value is None:
        return fallback
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def sync_policy_decision(
    cursor: Any,
    settings: HubSettings,
    *,
    host_id: int,
    policy_key: str,
    status: str,
    policy_hash: str,
    policy_revision: int,
    reason: str,
    decided_at: datetime | None,
    now: datetime,
) -> bool:
    """Persist current local decision when schema 012 is available.

    Returning False means the additive migration is not installed yet. Normal
    provider synchronization must continue; a later sync will recover the
    decision after migration.
    """
    if not policy_decision_table_available(cursor, settings):
        return False

    key = str(policy_key or "").strip()
    if not _POLICY_KEY_RE.fullmatch(key):
        raise ValueError("Invalid policy decision key.")

    table = table_identifier(settings, "policy_host_decisions")
    state = str(status or "none").strip().lower()
    if state in {"", "none"}:
        cursor.execute(
            f"DELETE FROM {table} WHERE policy_key=%s AND host_id=%s",
            (key, host_id),
        )
        return True
    if state != "rejected":
        raise ValueError("Invalid policy decision status.")

    digest = str(policy_hash or "").strip().lower()
    if not _HASH_RE.fullmatch(digest):
        raise ValueError("Invalid policy decision hash.")
    if isinstance(policy_revision, bool) or int(policy_revision) < 0:
        raise ValueError("Invalid policy decision revision.")
    message = str(reason or "").strip()
    if not message or len(message) > _MAX_REASON:
        raise ValueError("Invalid policy decision reason.")

    cursor.execute(
        f"INSERT INTO {table} "
        "(policy_key,host_id,policy_hash,policy_revision,status,reason,"
        "decided_at,reported_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
        "ON DUPLICATE KEY UPDATE policy_hash=VALUES(policy_hash),"
        "policy_revision=VALUES(policy_revision),status=VALUES(status),"
        "reason=VALUES(reason),decided_at=VALUES(decided_at),"
        "reported_at=VALUES(reported_at)",
        (
            key,
            host_id,
            digest,
            int(policy_revision),
            state,
            message,
            _utc_naive(decided_at, now),
            now,
        ),
    )
    return True


def list_policy_decisions(
    cursor: Any,
    settings: HubSettings,
    *,
    policy_key: str,
) -> dict[str, tuple[str, str, int, str, datetime | None]]:
    key = str(policy_key or "").strip()
    if not _POLICY_KEY_RE.fullmatch(key):
        raise ValueError("Invalid policy decision key.")
    if not policy_decision_table_available(cursor, settings):
        return {}

    table = table_identifier(settings, "policy_host_decisions")
    hosts = table_identifier(settings, "hosts")
    cursor.execute(
        f"SELECT h.machine_id,d.status,d.policy_hash,d.policy_revision,"
        "d.reason,d.decided_at "
        f"FROM {table} d JOIN {hosts} h ON h.id=d.host_id "
        "WHERE d.policy_key=%s",
        (key,),
    )
    return {
        str(row[0]): (
            str(row[1] or "none"),
            str(row[2] or ""),
            int(row[3] or 0),
            str(row[4] or ""),
            row[5],
        )
        for row in cursor.fetchall()
    }
