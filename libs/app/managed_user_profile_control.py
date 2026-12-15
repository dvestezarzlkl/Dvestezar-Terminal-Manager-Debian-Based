"""Local ownership guard for Hub Managed User Profiles.

The guard answers one question only: which locally editable identity fields are
owned by the active Hub profile. It performs no mutation and never contacts Hub.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from libs.app import cfg
from libs.app.hub.managed_user_profile_cache import (
    ManagedUserProfileCache,
    ManagedUserProfileCacheError,
    load_cache,
)


MODE_LOCAL: Final = "LOCAL"
MODE_TEMPLATE_AUDIT: Final = "TEMPLATE-AUDIT"
MODE_TEMPLATE_SYNC: Final = "TEMPLATE-SYNC"
MODE_DETACH_PENDING: Final = "DETACH-PENDING"
MODE_ERROR: Final = "ERROR"

FIELD_SHELL: Final = "shell"
FIELD_PRIVILEGE: Final = "privilege"
FIELD_DIALOUT: Final = "dialout"
FIELD_GROUPS: Final = "groups"
FIELD_AUTHORIZED_KEYS: Final = "authorized_keys"
FIELD_SSH_ACCESS: Final = "ssh_access"
FIELD_PASSWORD_STATE: Final = "password_state"
FIELD_TOTP_POLICY: Final = "totp_policy"

FIELD_PASSWORD_SECRET: Final = "password_secret"
FIELD_TOTP_SECRET: Final = "totp_secret"
FIELD_CONTACT: Final = "contact"

MANAGED_IDENTITY_FIELDS: Final = frozenset({
    FIELD_SHELL,
    FIELD_PRIVILEGE,
    FIELD_DIALOUT,
    FIELD_GROUPS,
    FIELD_AUTHORIZED_KEYS,
    FIELD_SSH_ACCESS,
    FIELD_PASSWORD_STATE,
    FIELD_TOTP_POLICY,
})
KEEP_LOCAL_FIELDS: Final = frozenset({
    FIELD_PASSWORD_SECRET,
    FIELD_TOTP_SECRET,
    FIELD_CONTACT,
})


@dataclass(frozen=True)
class ManagedProfileControl:
    username: str
    mode: str = MODE_LOCAL
    profile_key: str = ""
    revision: int = 0
    detach_pending: bool = False
    error: str = ""

    @property
    def authoritative(self) -> bool:
        return self.mode in {
            MODE_TEMPLATE_SYNC,
            MODE_DETACH_PENDING,
            MODE_ERROR,
        }

    def field_locked(self, field: str) -> bool:
        field_name = str(field or "").strip()
        from libs.app.user_access_profiles import terminal_restricted
        if terminal_restricted(self.username) and field_name in (
            (MANAGED_IDENTITY_FIELDS - {FIELD_GROUPS}) | {FIELD_PASSWORD_SECRET, FIELD_TOTP_SECRET}
        ):
            return True
        if field_name in KEEP_LOCAL_FIELDS:
            return False
        return self.authoritative and field_name in MANAGED_IDENTITY_FIELDS


def _machine_id() -> str:
    return str(
        getattr(
            getattr(cfg, "machineInfo", None),
            "machine_id",
            "",
        )
        or ""
    ).strip()


def managed_profile_control(
    username: str,
    *,
    cache: ManagedUserProfileCache | None = None,
    machine_id: str | None = None,
) -> ManagedProfileControl:
    user = str(username or "").strip()
    if not user:
        return ManagedProfileControl("", mode=MODE_ERROR, error="username missing")

    try:
        current = cache if cache is not None else load_cache()
    except ManagedUserProfileCacheError as exc:
        return ManagedProfileControl(
            user,
            mode=MODE_ERROR,
            error=type(exc).__name__,
        )

    local_machine = _machine_id() if machine_id is None else str(machine_id).strip()
    if current.machine_id and current.machine_id != local_machine:
        return ManagedProfileControl(
            user,
            mode=MODE_ERROR,
            error="machine-id mismatch",
        )

    assignment = next(
        (item for item in current.assignments if item.username == user),
        None,
    )
    if assignment is None:
        return ManagedProfileControl(user)

    pending = user in current.detach_requests
    mode = MODE_DETACH_PENDING if pending else assignment.ownership_mode
    if mode not in {
        MODE_TEMPLATE_AUDIT,
        MODE_TEMPLATE_SYNC,
        MODE_DETACH_PENDING,
    }:
        return ManagedProfileControl(
            user,
            mode=MODE_ERROR,
            profile_key=assignment.profile_key,
            revision=assignment.revision,
            error="unsupported ownership mode",
        )
    return ManagedProfileControl(
        username=user,
        mode=mode,
        profile_key=assignment.profile_key,
        revision=assignment.revision,
        detach_pending=pending,
    )
