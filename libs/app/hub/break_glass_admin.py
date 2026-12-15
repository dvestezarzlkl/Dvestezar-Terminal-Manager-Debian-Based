"""Actor-gated central issuance for immutable Hub break-glass grants."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any
from uuid import uuid4

from libs.app.break_glass import (
    BreakGlassGrant,
    BreakGlassScope,
    build_grant,
    normalize_scope,
    normalize_source_cidrs,
)

from .database import HubDatabase
from .host_groups import group_member_rows
from .schema import table_identifier


BREAK_GLASS_READ_PERMISSION = "identity.break_glass.read"
BREAK_GLASS_WRITE_PERMISSION = "identity.break_glass.write"
BREAK_GLASS_REVOKE_PERMISSION = "identity.break_glass.revoke"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class HubBreakGlassAdminError(ValueError):
    pass


class HubBreakGlassScopeConflict(HubBreakGlassAdminError):
    pass


@dataclass(frozen=True)
class HubBreakGlassActor:
    subject: str
    permissions: tuple[str, ...] = ()


@dataclass(frozen=True)
class HubBreakGlassScopePreview:
    scope: BreakGlassScope
    machine_ids: tuple[str, ...]
    snapshot_sha256: str

    @property
    def target_count(self) -> int:
        return len(self.machine_ids)


@dataclass(frozen=True)
class HubBreakGlassIssueResult:
    grant: BreakGlassGrant
    machine_ids: tuple[str, ...]
    snapshot_sha256: str


@dataclass(frozen=True)
class HubBreakGlassTargetAudit:
    machine_id: str
    delivered_at: datetime | None = None
    reported_status: str = ""
    applied_at: datetime | None = None
    completed_at: datetime | None = None
    last_error: str = ""
    reported_at: datetime | None = None


@dataclass(frozen=True)
class HubBreakGlassGrantAudit:
    grant_id: str
    username: str
    scope: BreakGlassScope
    key_fingerprint: str
    source_cidrs: tuple[str, ...]
    requested_by: str
    reason: str
    created_at: datetime
    expires_at: datetime
    target_snapshot_sha256: str
    revoked_at: datetime | None = None
    revoked_by: str = ""
    targets: tuple[HubBreakGlassTargetAudit, ...] = ()


def _db_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise HubBreakGlassAdminError(
            "Stored break-glass timestamp is invalid."
        )
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def scope_snapshot_sha256(machine_ids: tuple[str, ...]) -> str:
    values = tuple(sorted(str(value) for value in machine_ids))
    if not values or any(not value for value in values):
        raise HubBreakGlassAdminError(
            "Break-glass target snapshot must contain hosts."
        )
    if len(values) != len(set(values)):
        raise HubBreakGlassAdminError(
            "Break-glass target snapshot contains duplicate machine_id."
        )
    encoded = json.dumps(
        values,
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


class HubBreakGlassAdmin:
    def __init__(self, database: HubDatabase):
        if not isinstance(database, HubDatabase):
            raise TypeError("HubBreakGlassAdmin requires HubDatabase.")
        self.database = database
        self.settings = database.settings

    @staticmethod
    def _actor_subject(
        actor: HubBreakGlassActor,
        *,
        permission: str,
    ) -> str:
        if not isinstance(actor, HubBreakGlassActor):
            raise HubBreakGlassAdminError("Invalid break-glass actor.")
        subject = str(actor.subject or "").strip()
        if not subject or len(subject) > 128:
            raise HubBreakGlassAdminError(
                "Invalid break-glass actor identity."
            )
        permissions = set(actor.permissions)
        if permission == BREAK_GLASS_READ_PERMISSION:
            allowed = {
                BREAK_GLASS_READ_PERMISSION,
                BREAK_GLASS_WRITE_PERMISSION,
                BREAK_GLASS_REVOKE_PERMISSION,
            }
            if not (permissions & allowed):
                raise PermissionError(
                    "Missing identity.break_glass.read permission."
                )
        elif permission not in permissions:
            raise PermissionError(
                f"Missing {permission} permission."
            )
        return subject

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def _new_grant_id() -> str:
        return uuid4().hex

    def _resolve_scope_rows(
        self,
        cursor: Any,
        scope: BreakGlassScope,
        *,
        lock: bool,
    ) -> tuple[tuple[int, str], ...]:
        item = normalize_scope(scope)
        hosts = table_identifier(self.settings, "hosts")
        groups = table_identifier(self.settings, "host_groups")
        suffix = " FOR UPDATE" if lock else ""
        rows = None

        if item.kind == "host":
            cursor.execute(
                f"SELECT id,machine_id FROM {hosts} "
                "WHERE machine_id=%s" + suffix,
                (item.machine_id,),
            )
        elif item.kind == "group":
            cursor.execute(
                f"SELECT id FROM {groups} WHERE code=%s" + suffix,
                (item.group_code,),
            )
            group = cursor.fetchone()
            if group is None:
                raise HubBreakGlassAdminError(
                    "Break-glass target group does not exist."
                )
            rows = group_member_rows(
                cursor, self.settings, group_id=int(group[0]), lock=lock,
            )
        else:
            cursor.execute(
                f"SELECT id,machine_id FROM {hosts} "
                "ORDER BY machine_id" + suffix
            )

        if rows is None:
            rows = tuple(
                (int(row[0]), str(row[1] or "").strip())
                for row in cursor.fetchall()
            )
        if not rows or any(not machine_id for _, machine_id in rows):
            raise HubBreakGlassAdminError(
                "Break-glass scope resolves to no valid hosts."
            )
        machine_ids = tuple(machine_id for _, machine_id in rows)
        if len(machine_ids) != len(set(machine_ids)):
            raise HubBreakGlassAdminError(
                "Break-glass scope resolved duplicate machine_id."
            )
        return rows

    def list_grants(
        self,
        actor: HubBreakGlassActor,
    ) -> tuple[HubBreakGlassGrantAudit, ...]:
        """Return sanitized immutable grant audit + per-host delivery state."""
        self._actor_subject(
            actor,
            permission=BREAK_GLASS_READ_PERMISSION,
        )
        grants = table_identifier(self.settings, "break_glass_grants")
        targets = table_identifier(self.settings, "break_glass_grant_targets")
        result: list[HubBreakGlassGrantAudit] = []

        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT grant_id,username,scope_kind,scope_ref,"
                    "key_fingerprint,source_cidrs_json,requested_by,reason,"
                    "created_at,expires_at,target_snapshot_sha256,target_count,"
                    "revoked_at,revoked_by "
                    f"FROM {grants} ORDER BY created_at DESC,grant_id"
                )
                grant_rows = tuple(cursor.fetchall())
                for row in grant_rows:
                    grant_id = str(row[0])
                    kind = str(row[2])
                    scope_ref = str(row[3] or "")
                    scope = normalize_scope(
                        BreakGlassScope(
                            kind,
                            machine_id=scope_ref if kind == "host" else "",
                            group_code=scope_ref if kind == "group" else "",
                        )
                    )
                    try:
                        decoded_cidrs = json.loads(str(row[5]))
                    except json.JSONDecodeError as exc:
                        raise HubBreakGlassAdminError(
                            "Stored break-glass CIDR JSON is invalid."
                        ) from exc
                    source_cidrs = normalize_source_cidrs(decoded_cidrs)
                    snapshot_sha = str(row[10] or "")
                    if not _SHA256_RE.fullmatch(snapshot_sha):
                        raise HubBreakGlassAdminError(
                            "Stored break-glass target snapshot SHA is invalid."
                        )
                    target_count = int(row[11] or 0)

                    cursor.execute(
                        f"SELECT machine_id,delivered_at,reported_status,"
                        "applied_at,completed_at,last_error,reported_at "
                        f"FROM {targets} WHERE grant_id=%s ORDER BY machine_id",
                        (grant_id,),
                    )
                    target_items = tuple(
                        HubBreakGlassTargetAudit(
                            machine_id=str(target[0] or "").strip(),
                            delivered_at=_db_utc(target[1]),
                            reported_status=str(target[2] or ""),
                            applied_at=_db_utc(target[3]),
                            completed_at=_db_utc(target[4]),
                            last_error=str(target[5] or ""),
                            reported_at=_db_utc(target[6]),
                        )
                        for target in cursor.fetchall()
                    )
                    machine_ids = tuple(item.machine_id for item in target_items)
                    if (
                        not machine_ids
                        or any(not value for value in machine_ids)
                        or len(machine_ids) != target_count
                        or scope_snapshot_sha256(machine_ids) != snapshot_sha
                    ):
                        raise HubBreakGlassAdminError(
                            "Stored break-glass target snapshot integrity mismatch."
                        )

                    created_at = _db_utc(row[8])
                    expires_at = _db_utc(row[9])
                    if created_at is None or expires_at is None:
                        raise HubBreakGlassAdminError(
                            "Stored break-glass grant timestamps are incomplete."
                        )
                    result.append(HubBreakGlassGrantAudit(
                        grant_id=grant_id,
                        username=str(row[1]),
                        scope=scope,
                        key_fingerprint=str(row[4]),
                        source_cidrs=source_cidrs,
                        requested_by=str(row[6]),
                        reason=str(row[7]),
                        created_at=created_at,
                        expires_at=expires_at,
                        target_snapshot_sha256=snapshot_sha,
                        revoked_at=_db_utc(row[12]),
                        revoked_by=str(row[13] or ""),
                        targets=target_items,
                    ))
        return tuple(result)

    def preview_scope(
        self,
        actor: HubBreakGlassActor,
        scope: BreakGlassScope,
    ) -> HubBreakGlassScopePreview:
        self._actor_subject(
            actor,
            permission=BREAK_GLASS_READ_PERMISSION,
        )
        normalized = normalize_scope(scope)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                rows = self._resolve_scope_rows(
                    cursor,
                    normalized,
                    lock=False,
                )
        machine_ids = tuple(sorted(row[1] for row in rows))
        return HubBreakGlassScopePreview(
            normalized,
            machine_ids,
            scope_snapshot_sha256(machine_ids),
        )

    def issue_grant(
        self,
        actor: HubBreakGlassActor,
        *,
        scope: BreakGlassScope,
        public_key: str,
        source_cidrs: list[str] | tuple[str, ...],
        reason: str,
        ttl_seconds: int,
        expected_target_sha256: str,
        confirm_blast_radius: bool = False,
    ) -> HubBreakGlassIssueResult:
        subject = self._actor_subject(
            actor,
            permission=BREAK_GLASS_WRITE_PERMISSION,
        )
        expected = str(expected_target_sha256 or "").strip().lower()
        if not _SHA256_RE.fullmatch(expected):
            raise HubBreakGlassAdminError(
                "Valid expected break-glass target snapshot SHA-256 is required."
            )
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or ttl_seconds <= 0
        ):
            raise HubBreakGlassAdminError(
                "Break-glass ttl_seconds must be a positive integer."
            )

        normalized_scope = normalize_scope(scope)
        if not isinstance(confirm_blast_radius, bool):
            raise HubBreakGlassAdminError(
                "confirm_blast_radius must be boolean."
            )
        if (
            normalized_scope.kind in {"group", "all"}
            and not confirm_blast_radius
        ):
            raise HubBreakGlassAdminError(
                "Explicit blast-radius confirmation is required for "
                "group/all break-glass scope."
            )
        grants = table_identifier(self.settings, "break_glass_grants")
        targets = table_identifier(self.settings, "break_glass_grant_targets")
        now = self._now()

        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    rows = self._resolve_scope_rows(
                        cursor,
                        normalized_scope,
                        lock=True,
                    )
                    machine_ids = tuple(sorted(row[1] for row in rows))
                    actual = scope_snapshot_sha256(machine_ids)
                    if actual != expected:
                        raise HubBreakGlassScopeConflict(
                            "Break-glass blast radius changed after preview; "
                            "refresh and confirm the new host snapshot."
                        )

                    grant = build_grant(
                        grant_id=self._new_grant_id(),
                        scope=normalized_scope,
                        public_key=public_key,
                        source_cidrs=source_cidrs,
                        requested_by=subject,
                        reason=reason,
                        created_at=now,
                        expires_at=now + timedelta(seconds=int(ttl_seconds)),
                    )
                    scope_ref = (
                        grant.scope.machine_id
                        if grant.scope.kind == "host"
                        else grant.scope.group_code
                        if grant.scope.kind == "group"
                        else ""
                    )
                    cursor.execute(
                        f"INSERT INTO {grants} "
                        "(grant_id,username,scope_kind,scope_ref,public_key,"
                        "key_fingerprint,source_cidrs_json,requested_by,reason,"
                        "created_at,expires_at,target_snapshot_sha256,target_count,"
                        "revoked_at,revoked_by) "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NULL,'')",
                        (
                            grant.grant_id,
                            grant.username,
                            grant.scope.kind,
                            scope_ref,
                            grant.public_key,
                            grant.key_fingerprint,
                            json.dumps(
                                list(grant.source_cidrs),
                                ensure_ascii=True,
                                separators=(",", ":"),
                            ),
                            grant.requested_by,
                            grant.reason,
                            grant.created_at.replace(tzinfo=None),
                            grant.expires_at.replace(tzinfo=None),
                            actual,
                            len(rows),
                        ),
                    )
                    for host_id, machine_id in rows:
                        cursor.execute(
                            f"INSERT INTO {targets} "
                            "(grant_id,host_id,machine_id,delivered_at,"
                            "reported_status,applied_at,completed_at,last_error,"
                            "reported_at) VALUES (%s,%s,%s,NULL,'',NULL,NULL,'',NULL)",
                            (
                                grant.grant_id,
                                host_id,
                                machine_id,
                            ),
                        )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        return HubBreakGlassIssueResult(
            grant=grant,
            machine_ids=machine_ids,
            snapshot_sha256=actual,
        )

    def revoke_grant(
        self,
        actor: HubBreakGlassActor,
        *,
        grant_id: str,
    ) -> None:
        subject = self._actor_subject(
            actor,
            permission=BREAK_GLASS_REVOKE_PERMISSION,
        )
        identifier = str(grant_id or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{32}", identifier):
            raise HubBreakGlassAdminError("Invalid break-glass grant_id.")
        grants = table_identifier(self.settings, "break_glass_grants")
        now = self._now().replace(tzinfo=None)
        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"UPDATE {grants} SET "
                        "revoked_by=CASE WHEN revoked_at IS NULL THEN %s "
                        "ELSE revoked_by END,"
                        "revoked_at=COALESCE(revoked_at,%s) "
                        "WHERE grant_id=%s",
                        (subject, now, identifier),
                    )
                    if cursor.rowcount == 0:
                        cursor.execute(
                            f"SELECT 1 FROM {grants} WHERE grant_id=%s",
                            (identifier,),
                        )
                        if cursor.fetchone() is None:
                            raise HubBreakGlassAdminError(
                                "Break-glass grant does not exist."
                            )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
