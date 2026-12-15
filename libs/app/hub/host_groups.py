"""Shared read-only Hub group membership and scope resolution.

Before migration 016, the existing primary group is authoritative. Once
migration 016 is recorded, N:M membership alone is authoritative; never
union a stale legacy primary group back into a security scope.
"""
from __future__ import annotations

from typing import Any

from .schema import table_identifier
from .settings import HubSettings

MULTIGROUP_SCHEMA_VERSION = 16


def multigroup_active(cursor: Any, settings: HubSettings) -> bool:
    migrations = table_identifier(settings, "schema_migrations")
    cursor.execute(
        f"SELECT version FROM {migrations} WHERE version=%s",
        (MULTIGROUP_SCHEMA_VERSION,),
    )
    return cursor.fetchone() is not None


def host_group_ids(
    cursor: Any, settings: HubSettings, *, host_id: int,
    legacy_group_id: int | None,
) -> tuple[int, ...]:
    if not multigroup_active(cursor, settings):
        return (int(legacy_group_id),) if legacy_group_id is not None else ()
    table = table_identifier(settings, "host_group_memberships")
    cursor.execute(
        f"SELECT group_id FROM {table} WHERE host_id=%s ORDER BY group_id",
        (host_id,),
    )
    return tuple(int(row[0]) for row in cursor.fetchall())


def group_member_rows(
    cursor: Any, settings: HubSettings, *, group_id: int, lock: bool = False,
) -> tuple[tuple[int, str], ...]:
    """Resolve concrete members, optionally locking the selected rows."""
    hosts = table_identifier(settings, "hosts")
    suffix = " FOR UPDATE" if lock else ""
    if multigroup_active(cursor, settings):
        members = table_identifier(settings, "host_group_memberships")
        cursor.execute(
            f"SELECT h.id,h.machine_id FROM {members} m "
            f"JOIN {hosts} h ON h.id=m.host_id "
            "WHERE m.group_id=%s ORDER BY h.machine_id" + suffix,
            (group_id,),
        )
    else:
        cursor.execute(
            f"SELECT id,machine_id FROM {hosts} "
            "WHERE group_id=%s ORDER BY machine_id" + suffix,
            (group_id,),
        )
    rows = tuple((int(row[0]), str(row[1] or "").strip()) for row in cursor.fetchall())
    if any(not machine_id for _, machine_id in rows):
        raise ValueError("Invalid Hub group member identity.")
    if len({machine_id for _, machine_id in rows}) != len(rows):
        raise ValueError("Duplicate Hub group member identity.")
    return rows
