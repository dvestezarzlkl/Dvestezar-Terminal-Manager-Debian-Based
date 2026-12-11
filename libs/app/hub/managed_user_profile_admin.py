"""Trusted central writer for Hub Managed User Profiles.

This service mutates Hub desired-state metadata only. It cannot invoke the
identity.user handler, sshd, usermod, authorized_keys or any host Apply path.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from .database import HubDatabase
from .managed_user_profiles import (
    OWNERSHIP_LOCAL,
    OWNERSHIP_TEMPLATE_AUDIT,
    OWNERSHIP_TEMPLATE_SYNC,
    canonical_template_json,
    list_host_states,
    load_profile_revision,
    managed_user_profile_document_hash,
    managed_user_profile_hash,
    normalize_profile_key,
    validate_hub_safe_template,
)
from .models import (
    HubManagedUserProfileActor,
    HubManagedUserProfileHostState,
    HubManagedUserProfileRevision,
)
from .schema import table_identifier


MANAGED_USER_PROFILE_READ_PERMISSION = "identity.profile.read"
MANAGED_USER_PROFILE_WRITE_PERMISSION = "identity.profile.write"


class HubManagedUserProfileAdminError(ValueError):
    pass


class HubManagedUserProfileRevisionConflict(HubManagedUserProfileAdminError):
    pass


class HubManagedUserProfileAdmin:
    def __init__(self, database: HubDatabase):
        if not isinstance(database, HubDatabase):
            raise TypeError("HubManagedUserProfileAdmin requires HubDatabase.")
        self.database = database
        self.settings = database.settings

    @staticmethod
    def _actor_subject(
        actor: HubManagedUserProfileActor,
        *,
        write: bool,
    ) -> str:
        if not isinstance(actor, HubManagedUserProfileActor):
            raise HubManagedUserProfileAdminError(
                "Invalid managed user profile actor."
            )
        subject = str(actor.subject or "").strip()
        if not subject or len(subject) > 128:
            raise HubManagedUserProfileAdminError(
                "Invalid managed user profile actor identity."
            )
        permissions = set(actor.permissions)
        if write:
            if MANAGED_USER_PROFILE_WRITE_PERMISSION not in permissions:
                raise PermissionError("Missing identity.profile.write permission.")
        elif not (
            MANAGED_USER_PROFILE_READ_PERMISSION in permissions
            or MANAGED_USER_PROFILE_WRITE_PERMISSION in permissions
        ):
            raise PermissionError("Missing identity.profile.read permission.")
        return subject

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc).replace(tzinfo=None)

    def get_revision(
        self,
        actor: HubManagedUserProfileActor,
        profile_key: str,
        revision: int | None = None,
    ) -> HubManagedUserProfileRevision | None:
        self._actor_subject(actor, write=False)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                return load_profile_revision(
                    cursor,
                    self.settings,
                    profile_key=profile_key,
                    revision=revision,
                )

    def list_profiles(
        self,
        actor: HubManagedUserProfileActor,
    ) -> tuple[HubManagedUserProfileRevision, ...]:
        self._actor_subject(actor, write=False)
        profiles = table_identifier(self.settings, "managed_user_profiles")
        result: list[HubManagedUserProfileRevision] = []
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"SELECT profile_key,current_revision FROM {profiles} "
                    "ORDER BY profile_key"
                )
                rows = tuple(cursor.fetchall())
                for profile_key, revision in rows:
                    item = load_profile_revision(
                        cursor,
                        self.settings,
                        profile_key=str(profile_key),
                        revision=int(revision),
                    )
                    if item is None:
                        raise HubManagedUserProfileAdminError(
                            "Managed user profile current revision is missing."
                        )
                    result.append(item)
        return tuple(result)

    def list_host_states(
        self,
        actor: HubManagedUserProfileActor,
    ) -> tuple[HubManagedUserProfileHostState, ...]:
        self._actor_subject(actor, write=False)
        with self.database.connect() as connection:
            with connection.cursor() as cursor:
                return list_host_states(cursor, self.settings)

    def put_revision(
        self,
        actor: HubManagedUserProfileActor,
        *,
        profile_key: str,
        document: Mapping[str, Any],
        expected_revision: int,
    ) -> HubManagedUserProfileRevision:
        subject = self._actor_subject(actor, write=True)
        key = normalize_profile_key(profile_key)
        if isinstance(expected_revision, bool) or int(expected_revision) < 0:
            raise HubManagedUserProfileAdminError(
                "Invalid expected managed user profile revision."
            )
        username = validate_hub_safe_template(document, require_portable=True)
        document_json = canonical_template_json(document, require_portable=True)
        document_sha = managed_user_profile_document_hash(document)
        state_sha = managed_user_profile_hash(document)
        profiles = table_identifier(self.settings, "managed_user_profiles")
        revisions = table_identifier(self.settings, "managed_user_profile_revisions")
        now = self._now()

        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT username,current_revision FROM {profiles} "
                        "WHERE profile_key=%s FOR UPDATE",
                        (key,),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        if int(expected_revision) != 0:
                            raise HubManagedUserProfileRevisionConflict(
                                "Managed user profile revision conflict: "
                                f"expected {expected_revision}, current 0."
                            )
                        cursor.execute(
                            f"INSERT INTO {profiles} "
                            "(profile_key,username,current_revision,created_at,"
                            "created_by,updated_at,updated_by) "
                            "VALUES (%s,%s,0,%s,%s,%s,%s)",
                            (key, username, now, subject, now, subject),
                        )
                        current_revision = 0
                    else:
                        current_username = str(row[0])
                        current_revision = int(row[1] or 0)
                        if current_username != username:
                            raise HubManagedUserProfileAdminError(
                                "Managed user profile username is immutable."
                            )
                        if current_revision != int(expected_revision):
                            raise HubManagedUserProfileRevisionConflict(
                                "Managed user profile revision conflict: "
                                f"expected {expected_revision}, current "
                                f"{current_revision}."
                            )
                        if current_revision > 0:
                            current = load_profile_revision(
                                cursor,
                                self.settings,
                                profile_key=key,
                                revision=current_revision,
                            )
                            if current is None:
                                raise HubManagedUserProfileAdminError(
                                    "Managed user profile current revision is missing."
                                )
                            if current.state_sha256 == state_sha:
                                connection.commit()
                                return current

                    next_revision = current_revision + 1
                    cursor.execute(
                        f"INSERT INTO {revisions} "
                        "(profile_key,revision,document_sha256,state_sha256,"
                        "document_json,created_at,created_by) "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        (
                            key,
                            next_revision,
                            document_sha,
                            state_sha,
                            document_json,
                            now,
                            subject,
                        ),
                    )
                    cursor.execute(
                        f"UPDATE {profiles} SET current_revision=%s,"
                        "updated_at=%s,updated_by=%s WHERE profile_key=%s",
                        (next_revision, now, subject, key),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

        result = self.get_revision(actor, key, next_revision)
        if result is None:
            raise HubManagedUserProfileAdminError(
                "Managed user profile revision disappeared after commit."
            )
        return result

    def assign_host(
        self,
        actor: HubManagedUserProfileActor,
        *,
        machine_id: str,
        profile_key: str,
        revision: int | None = None,
        ownership_mode: str = OWNERSHIP_TEMPLATE_AUDIT,
        sync_enabled: bool = False,
    ) -> None:
        self._actor_subject(actor, write=True)
        machine = str(machine_id or "").strip()
        if not machine:
            raise HubManagedUserProfileAdminError("machine_id is required.")
        key = normalize_profile_key(profile_key)
        mode = str(ownership_mode or "").strip().upper()
        if mode not in {OWNERSHIP_TEMPLATE_AUDIT, OWNERSHIP_TEMPLATE_SYNC}:
            raise HubManagedUserProfileAdminError(
                "Active profile assignment requires TEMPLATE-AUDIT or TEMPLATE-SYNC."
            )
        if not isinstance(sync_enabled, bool):
            raise HubManagedUserProfileAdminError("sync_enabled must be boolean.")
        if sync_enabled:
            raise HubManagedUserProfileAdminError(
                "Managed user profile automatic sync is not enabled yet."
            )

        hosts = table_identifier(self.settings, "hosts")
        assignments = table_identifier(self.settings, "managed_user_profile_hosts")
        now = self._now()
        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT id FROM {hosts} WHERE machine_id=%s FOR UPDATE",
                        (machine,),
                    )
                    host_row = cursor.fetchone()
                    if host_row is None:
                        raise HubManagedUserProfileAdminError(
                            "Target host does not exist."
                        )
                    desired = load_profile_revision(
                        cursor,
                        self.settings,
                        profile_key=key,
                        revision=revision,
                    )
                    if desired is None:
                        raise HubManagedUserProfileAdminError(
                            "Managed user profile revision does not exist."
                        )
                    cursor.execute(
                        f"INSERT INTO {assignments} "
                        "(host_id,username,ownership_mode,profile_key,"
                        "desired_revision,observed_sha256,last_applied_revision,"
                        "sync_enabled,reported_at,detached_at) "
                        "VALUES (%s,%s,%s,%s,%s,'',0,0,NULL,NULL) "
                        "ON DUPLICATE KEY UPDATE ownership_mode=VALUES(ownership_mode),"
                        "profile_key=VALUES(profile_key),"
                        "desired_revision=VALUES(desired_revision),"
                        "sync_enabled=0,detached_at=NULL",
                        (
                            int(host_row[0]),
                            desired.username,
                            mode,
                            desired.profile_key,
                            desired.revision,
                        ),
                    )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def detach_host(
        self,
        actor: HubManagedUserProfileActor,
        *,
        machine_id: str,
        username: str,
    ) -> None:
        self._actor_subject(actor, write=True)
        machine = str(machine_id or "").strip()
        user = str(username or "").strip()
        if not machine or not user:
            raise HubManagedUserProfileAdminError(
                "machine_id and username are required."
            )
        hosts = table_identifier(self.settings, "hosts")
        assignments = table_identifier(self.settings, "managed_user_profile_hosts")
        now = self._now()
        with self.database.connect() as connection:
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        f"SELECT id FROM {hosts} WHERE machine_id=%s",
                        (machine,),
                    )
                    host_row = cursor.fetchone()
                    if host_row is None:
                        raise HubManagedUserProfileAdminError(
                            "Target host does not exist."
                        )
                    cursor.execute(
                        f"UPDATE {assignments} SET ownership_mode=%s,"
                        "sync_enabled=0,detached_at=%s "
                        "WHERE host_id=%s AND username=%s",
                        (OWNERSHIP_LOCAL, now, int(host_row[0]), user),
                    )
                    if cursor.rowcount != 1:
                        raise HubManagedUserProfileAdminError(
                            "Managed user profile assignment does not exist."
                        )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
