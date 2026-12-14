"""Typed, actor-gated administration of user-owned Hub host groups.

No host inventory collector may write these records. Group changes modify
desired-state metadata only and never issue grants or apply live policies.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from typing import Any

from .database import HubDatabase
from .firewall_policy_store import load_effective_central_policy, sync_policy_host_state
from .host_groups import host_group_ids, multigroup_active
from .schema import table_identifier

HOST_GROUP_READ_PERMISSION = "hub.groups.read"
HOST_GROUP_WRITE_PERMISSION = "hub.groups.write"
_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,62}$")
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class HubHostGroupError(ValueError):
    pass


class HubHostGroupConflict(HubHostGroupError):
    pass


@dataclass(frozen=True)
class HubHostGroupActor:
    subject: str
    permissions: tuple[str, ...] = ()


@dataclass(frozen=True)
class HubHostGroup:
    code: str
    name: str
    description: str
    member_count: int = 0


@dataclass(frozen=True)
class HubHostMemberships:
    machine_id: str
    group_codes: tuple[str, ...]
    snapshot_sha256: str


def membership_snapshot(machine_id: str, codes: tuple[str, ...]) -> HubHostMemberships:
    canonical = tuple(sorted(codes))
    if not machine_id or len(canonical) != len(set(canonical)):
        raise HubHostGroupError("Invalid host group membership snapshot.")
    payload = json.dumps([machine_id, canonical], separators=(",", ":"), ensure_ascii=True)
    return HubHostMemberships(
        machine_id, canonical, sha256(payload.encode("utf-8")).hexdigest(),
    )


class HubHostGroupAdmin:
    def __init__(self, database: HubDatabase):
        if not isinstance(database, HubDatabase):
            raise TypeError("HubHostGroupAdmin requires HubDatabase.")
        self.database = database
        self.settings = database.settings

    @staticmethod
    def _authorize(actor: HubHostGroupActor, *, write: bool) -> None:
        if not isinstance(actor, HubHostGroupActor):
            raise HubHostGroupError("Invalid group actor.")
        subject = str(actor.subject or "").strip()
        if not subject or len(subject) > 128:
            raise HubHostGroupError("Invalid group actor identity.")
        permissions = set(actor.permissions)
        if write:
            if HOST_GROUP_WRITE_PERMISSION not in permissions:
                raise PermissionError("Missing hub.groups.write permission.")
        elif not permissions.intersection({HOST_GROUP_READ_PERMISSION, HOST_GROUP_WRITE_PERMISSION}):
            raise PermissionError("Missing hub.groups.read permission.")

    def _require_active(self, cursor: Any) -> None:
        if not multigroup_active(cursor, self.settings):
            raise HubHostGroupError("Host group membership migration 016 is not applied.")

    def _catalog(self, cursor: Any, *, lock: bool = False) -> dict[int, str]:
        groups = table_identifier(self.settings, "host_groups")
        cursor.execute(
            f"SELECT id,code FROM {groups} ORDER BY id" + (" FOR UPDATE" if lock else "")
        )
        return {int(row[0]): str(row[1]) for row in cursor.fetchall()}

    def list_groups(self, actor: HubHostGroupActor) -> tuple[HubHostGroup, ...]:
        self._authorize(actor, write=False)
        groups = table_identifier(self.settings, "host_groups")
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                if multigroup_active(cursor, self.settings):
                    members = table_identifier(self.settings, "host_group_memberships")
                    join = f"LEFT JOIN {members} m ON m.group_id=g.id"
                    count = "m.host_id"
                else:
                    hosts = table_identifier(self.settings, "hosts")
                    join = f"LEFT JOIN {hosts} m ON m.group_id=g.id"
                    count = "m.id"
                cursor.execute(
                    f"SELECT g.code,g.name,g.description,COUNT({count}) FROM {groups} g "
                    f"{join} GROUP BY g.id,g.code,g.name,g.description ORDER BY g.code"
                )
                return tuple(HubHostGroup(str(c), str(n), str(d or ""), int(k))
                             for c, n, d, k in cursor.fetchall())

    def create_group(
        self, actor: HubHostGroupActor, *, code: str, name: str, description: str = "",
    ) -> HubHostGroup:
        self._authorize(actor, write=True)
        if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
            raise HubHostGroupError("Invalid group code.")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 255:
            raise HubHostGroupError("Invalid group name.")
        if not isinstance(description, str) or len(description.encode("utf-8")) > 60000:
            raise HubHostGroupError("Invalid group description.")
        name = name.strip()
        groups = table_identifier(self.settings, "host_groups")
        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    self._require_active(cursor)
                    cursor.execute(f"SELECT id FROM {groups} WHERE code=%s FOR UPDATE", (code,))
                    if cursor.fetchone() is not None:
                        raise HubHostGroupConflict("Group code already exists.")
                    cursor.execute(
                        f"INSERT INTO {groups} (code,name,description) VALUES (%s,%s,%s)",
                        (code, name, description),
                    )
                    cursor.execute(f"SELECT code,name,description FROM {groups} WHERE code=%s", (code,))
                    row = cursor.fetchone()
                    if row is None:
                        raise RuntimeError("Group read-back failed.")
                    result = HubHostGroup(str(row[0]), str(row[1]), str(row[2] or ""), 0)
                connection.commit()
                return result
            except Exception:
                connection.rollback()
                raise

    def _host(self, cursor: Any, machine_id: str, *, lock: bool = False) -> tuple[int, int | None]:
        if not isinstance(machine_id, str) or not machine_id.strip() or len(machine_id) > 64:
            raise HubHostGroupError("Invalid host identity.")
        hosts = table_identifier(self.settings, "hosts")
        cursor.execute(
            f"SELECT id,group_id FROM {hosts} WHERE machine_id=%s" + (" FOR UPDATE" if lock else ""),
            (machine_id,),
        )
        row = cursor.fetchone()
        if row is None:
            raise HubHostGroupError("Host does not exist.")
        return int(row[0]), int(row[1]) if row[1] is not None else None

    def _snapshot(
        self, cursor: Any, machine_id: str, host_id: int,
        primary: int | None, catalog: dict[int, str],
    ) -> HubHostMemberships:
        ids = host_group_ids(
            cursor, self.settings, host_id=host_id, legacy_group_id=primary,
        )
        if any(group_id not in catalog for group_id in ids):
            raise HubHostGroupError("Membership references a missing group.")
        return membership_snapshot(machine_id, tuple(catalog[group_id] for group_id in ids))

    def get_memberships(self, actor: HubHostGroupActor, machine_id: str) -> HubHostMemberships:
        self._authorize(actor, write=False)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                host_id, primary = self._host(cursor, machine_id)
                return self._snapshot(cursor, machine_id, host_id, primary, self._catalog(cursor))

    def replace_memberships(
        self, actor: HubHostGroupActor, *, machine_id: str,
        group_codes: tuple[str, ...], expected_snapshot_sha256: str,
    ) -> HubHostMemberships:
        self._authorize(actor, write=True)
        if not isinstance(expected_snapshot_sha256, str) or not _SHA_RE.fullmatch(expected_snapshot_sha256):
            raise HubHostGroupError("Invalid expected membership snapshot SHA.")
        if (
            not isinstance(group_codes, (tuple, list))
            or any(not isinstance(code, str) or not code for code in group_codes)
            or len(group_codes) != len(set(group_codes))
        ):
            raise HubHostGroupError("Invalid or duplicate group codes.")
        groups = table_identifier(self.settings, "host_groups")
        members = table_identifier(self.settings, "host_group_memberships")
        hosts = table_identifier(self.settings, "hosts")
        meta = table_identifier(self.settings, "firewall_policy_meta")
        now = datetime.now(timezone.utc)
        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    self._require_active(cursor)
                    # Serialize catalog/membership changes with group-scoped
                    # Break-Glass issuance. Never mutate issued grant targets.
                    catalog = self._catalog(cursor, lock=True)
                    by_code = {code: group_id for group_id, code in catalog.items()}
                    if any(code not in by_code for code in group_codes):
                        raise HubHostGroupError("Unknown group code.")
                    host_id, primary = self._host(cursor, machine_id, lock=True)
                    current = self._snapshot(cursor, machine_id, host_id, primary, catalog)
                    if current.snapshot_sha256 != expected_snapshot_sha256:
                        raise HubHostGroupConflict("Host group memberships changed; review again.")
                    desired = membership_snapshot(machine_id, tuple(group_codes))
                    if desired == current:
                        connection.commit()
                        return current

                    cursor.execute(f"SELECT revision FROM {meta} WHERE id=1 FOR UPDATE")
                    revision_row = cursor.fetchone()
                    if revision_row is None:
                        raise RuntimeError("Central firewall policy metadata is missing.")
                    revision = int(revision_row[0])
                    group_ids = tuple(sorted(by_code[code] for code in desired.group_codes))
                    cursor.execute(f"DELETE FROM {members} WHERE host_id=%s", (host_id,))
                    if group_ids:
                        cursor.executemany(
                            f"INSERT INTO {members} (host_id,group_id) VALUES (%s,%s)",
                            [(host_id, group_id) for group_id in group_ids],
                        )
                    # Legacy primary is only a compatibility/display mirror,
                    # never a scope source once migration 016 is active.
                    primary = primary if primary in group_ids else (group_ids[0] if group_ids else None)
                    cursor.execute(f"UPDATE {hosts} SET group_id=%s WHERE id=%s", (primary, host_id))
                    update = load_effective_central_policy(
                        cursor, self.settings, host_id=host_id, machine_id=machine_id,
                        group_id=primary, generated_at=now, revision=revision,
                    )
                    # Fail before commit on ambiguous VPN/rule identities or
                    # broken central references; this is pure validation only.
                    from libs.app.menus.app_40_firewall.composition import compose_firewall_policy
                    from libs.app.menus.app_40_firewall.config import FirewallConfig
                    compose_firewall_policy(FirewallConfig(), update, machine_id=machine_id)
                    sync_policy_host_state(
                        cursor, self.settings, host_id=host_id, update=update,
                        reported=None, now=now.replace(tzinfo=None),
                    )
                    result = self._snapshot(cursor, machine_id, host_id, primary, catalog)
                    if result != desired:
                        raise RuntimeError("Host group membership read-back failed.")
                connection.commit()
                return result
            except Exception:
                connection.rollback()
                raise
