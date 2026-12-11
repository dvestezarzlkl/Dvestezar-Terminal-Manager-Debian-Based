"""Read-only typed storage helpers for Hub Managed User Profiles.

This module deliberately has no Apply path and no profile mutation API yet.
Schema 014 provides revisioned storage plus host ownership/reporting state.
The first rollout surface is TEMPLATE-AUDIT only.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Mapping

from libs.app.identity_user_template import (
    SECRET_KEEP_LOCAL,
    template_username,
)

from .models import (
    HubManagedUserProfileHostState,
    HubManagedUserProfileRevision,
)
from .schema import table_identifier
from .settings import HubSettings


OWNERSHIP_LOCAL = "LOCAL"
OWNERSHIP_TEMPLATE_AUDIT = "TEMPLATE-AUDIT"
OWNERSHIP_TEMPLATE_SYNC = "TEMPLATE-SYNC"
OWNERSHIP_MODES = frozenset({
    OWNERSHIP_LOCAL,
    OWNERSHIP_TEMPLATE_AUDIT,
    OWNERSHIP_TEMPLATE_SYNC,
})

_PROFILE_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,62}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_PARAM_KEYS = frozenset({"account", "privilege", "password", "totp", "ssh"})
_ALLOWED_PASSWORD_KEYS = frozenset({"has_password", "locked", "secret_policy"})
_ALLOWED_TOTP_KEYS = frozenset({
    "mode", "secret_policy", "secret_initialized", "secret_safe",
})
_PUBLIC_KEY_MEDIA_TYPE = "application/x-openssh-public-key"


class HubManagedUserProfileError(ValueError):
    pass


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def normalize_profile_key(value: str) -> str:
    key = str(value or "").strip()
    if not _PROFILE_KEY_RE.fullmatch(key):
        raise HubManagedUserProfileError("Invalid managed user profile key.")
    return key


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise HubManagedUserProfileError(f"{label} must be an object.")
    return value


def _reject_extra(value: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = set(value) - allowed
    if extra:
        raise HubManagedUserProfileError(
            f"Unsupported {label} fields: " + ", ".join(sorted(extra))
        )


def validate_hub_safe_template(
    raw: Mapping[str, Any],
    *,
    require_portable: bool = True,
) -> str:
    """Validate template structure plus the Hub secret/public-resource boundary."""
    username = template_username(raw, require_portable=require_portable)
    targets = raw.get("targets")
    if not isinstance(targets, list) or len(targets) != 1:
        raise HubManagedUserProfileError("Managed user profile needs one target.")
    target = _mapping(targets[0], "target")
    operations = target.get("operations")
    if not isinstance(operations, list) or len(operations) != 1:
        raise HubManagedUserProfileError("Managed user profile needs one operation.")
    operation = _mapping(operations[0], "operation")
    params = _mapping(operation.get("params"), "identity params")
    _reject_extra(params, _ALLOWED_PARAM_KEYS, "identity params")

    password = _mapping(params.get("password"), "password")
    _reject_extra(password, _ALLOWED_PASSWORD_KEYS, "password")
    if password.get("secret_policy") != SECRET_KEEP_LOCAL:
        raise HubManagedUserProfileError(
            "Password secret policy must remain keep-local."
        )

    totp = _mapping(params.get("totp"), "totp")
    _reject_extra(totp, _ALLOWED_TOTP_KEYS, "totp")
    if totp.get("secret_policy") != SECRET_KEEP_LOCAL:
        raise HubManagedUserProfileError(
            "TOTP secret policy must remain keep-local."
        )

    resources = raw.get("resources", {})
    if not isinstance(resources, Mapping):
        raise HubManagedUserProfileError("Template resources must be an object.")
    for name, resource_raw in resources.items():
        resource = _mapping(resource_raw, f"resource {name!r}")
        if resource.get("encoding") not in {"text", "base64"}:
            raise HubManagedUserProfileError(
                "Managed user profiles allow only inline public-key resources."
            )
        if resource.get("media_type") != _PUBLIC_KEY_MEDIA_TYPE:
            raise HubManagedUserProfileError(
                "Managed user profiles allow only OpenSSH public-key resources."
            )
        if not isinstance(resource.get("value"), str):
            raise HubManagedUserProfileError("Public-key resource value must be text.")
    return username


def canonical_template_json(
    raw: Mapping[str, Any],
    *,
    require_portable: bool = True,
) -> str:
    validate_hub_safe_template(raw, require_portable=require_portable)
    try:
        return json.dumps(
            raw,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise HubManagedUserProfileError(
            "Managed user profile is not JSON serializable."
        ) from exc


def managed_user_profile_document_hash(raw: Mapping[str, Any]) -> str:
    """Hash the exact canonical portable document stored in one Hub revision."""
    return hashlib.sha256(
        canonical_template_json(raw, require_portable=True).encode("utf-8")
    ).hexdigest()


def managed_user_profile_hash(
    raw: Mapping[str, Any],
    *,
    require_portable: bool = True,
) -> str:
    """Hash semantic identity state while excluding volatile export metadata."""
    validate_hub_safe_template(raw, require_portable=require_portable)
    try:
        normalized = json.loads(json.dumps(raw, ensure_ascii=False))
    except (TypeError, ValueError) as exc:
        raise HubManagedUserProfileError(
            "Managed user profile is not JSON serializable."
        ) from exc
    metadata = normalized.get("metadata")
    if isinstance(metadata, dict):
        normalized["metadata"] = {
            key: metadata[key]
            for key in ("kind", "template_version", "name")
            if key in metadata
        }
    encoded = json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _decode_revision_document(
    profile_key: str,
    username: str,
    revision: int,
    document_sha256: str,
    state_sha256: str,
    document_json: str,
    created_at: datetime | None,
    created_by: str,
) -> HubManagedUserProfileRevision:
    if revision <= 0:
        raise HubManagedUserProfileError("Invalid managed user profile revision.")
    digest = str(document_sha256 or "").lower()
    if not _SHA256_RE.fullmatch(digest):
        raise HubManagedUserProfileError("Invalid managed user profile SHA-256.")
    try:
        raw = json.loads(str(document_json))
    except json.JSONDecodeError as exc:
        raise HubManagedUserProfileError(
            "Stored managed user profile JSON is invalid."
        ) from exc
    if not isinstance(raw, Mapping):
        raise HubManagedUserProfileError(
            "Stored managed user profile document is not an object."
        )
    actual_user = validate_hub_safe_template(raw)
    if actual_user != username:
        raise HubManagedUserProfileError(
            "Stored managed user profile username does not match the document."
        )
    if managed_user_profile_document_hash(raw) != digest:
        raise HubManagedUserProfileError(
            "Stored managed user profile document SHA-256 does not match."
        )
    state_digest = str(state_sha256 or "").lower()
    if not _SHA256_RE.fullmatch(state_digest):
        raise HubManagedUserProfileError("Invalid managed user profile state SHA-256.")
    if managed_user_profile_hash(raw) != state_digest:
        raise HubManagedUserProfileError(
            "Stored managed user profile state SHA-256 does not match."
        )
    return HubManagedUserProfileRevision(
        profile_key=profile_key,
        username=username,
        revision=revision,
        document_sha256=digest,
        state_sha256=state_digest,
        document=raw,
        created_at=_aware(created_at),
        created_by=str(created_by or ""),
    )


def load_profile_revision(
    cursor: Any,
    settings: HubSettings,
    *,
    profile_key: str,
    revision: int | None = None,
) -> HubManagedUserProfileRevision | None:
    key = normalize_profile_key(profile_key)
    profiles = table_identifier(settings, "managed_user_profiles")
    revisions = table_identifier(settings, "managed_user_profile_revisions")
    if revision is None:
        cursor.execute(
            f"SELECT p.profile_key,p.username,p.current_revision,"
            "r.document_sha256,r.state_sha256,r.document_json,r.created_at,r.created_by "
            f"FROM {profiles} p JOIN {revisions} r "
            "ON r.profile_key=p.profile_key AND r.revision=p.current_revision "
            "WHERE p.profile_key=%s",
            (key,),
        )
    else:
        if isinstance(revision, bool) or int(revision) <= 0:
            raise HubManagedUserProfileError("Invalid managed user profile revision.")
        cursor.execute(
            f"SELECT p.profile_key,p.username,r.revision,"
            "r.document_sha256,r.state_sha256,r.document_json,r.created_at,r.created_by "
            f"FROM {profiles} p JOIN {revisions} r ON r.profile_key=p.profile_key "
            "WHERE p.profile_key=%s AND r.revision=%s",
            (key, int(revision)),
        )
    row = cursor.fetchone()
    if row is None:
        return None
    return _decode_revision_document(
        profile_key=str(row[0]),
        username=str(row[1]),
        revision=int(row[2]),
        document_sha256=str(row[3]),
        state_sha256=str(row[4]),
        document_json=str(row[5]),
        created_at=row[6],
        created_by=str(row[7] or ""),
    )


def list_host_states(
    cursor: Any,
    settings: HubSettings,
) -> tuple[HubManagedUserProfileHostState, ...]:
    """Return central ownership/drift view without mutating profile or host state."""
    hosts = table_identifier(settings, "hosts")
    assignments = table_identifier(settings, "managed_user_profile_hosts")
    revisions = table_identifier(settings, "managed_user_profile_revisions")
    cursor.execute(
        f"SELECT h.machine_id,h.hostname,a.username,a.ownership_mode,"
        "COALESCE(a.profile_key,''),a.desired_revision,"
        "COALESCE(r.state_sha256,''),COALESCE(a.observed_sha256,''),"
        "COALESCE(a.cached_profile_key,''),a.cached_revision,"
        "COALESCE(a.cached_sha256,''),COALESCE(a.audit_error,''),"
        "a.last_applied_revision,a.sync_enabled,a.reported_at,a.detached_at "
        f"FROM {assignments} a JOIN {hosts} h ON h.id=a.host_id "
        f"LEFT JOIN {revisions} r ON r.profile_key=a.profile_key "
        "AND r.revision=a.desired_revision "
        "ORDER BY COALESCE(NULLIF(h.name,''),NULLIF(h.fqdn,''),h.hostname),"
        "a.username"
    )
    result: list[HubManagedUserProfileHostState] = []
    for row in cursor.fetchall():
        mode = str(row[3] or "")
        if mode not in OWNERSHIP_MODES:
            raise HubManagedUserProfileError(
                "Stored managed user profile ownership mode is invalid."
            )
        desired_sha = str(row[6] or "").lower()
        observed_sha = str(row[7] or "").lower()
        cached_sha = str(row[10] or "").lower()
        if desired_sha and not _SHA256_RE.fullmatch(desired_sha):
            raise HubManagedUserProfileError(
                "Stored desired managed user profile SHA-256 is invalid."
            )
        if observed_sha and not _SHA256_RE.fullmatch(observed_sha):
            raise HubManagedUserProfileError(
                "Stored observed managed user profile SHA-256 is invalid."
            )
        if cached_sha and not _SHA256_RE.fullmatch(cached_sha):
            raise HubManagedUserProfileError(
                "Stored cached managed user profile SHA-256 is invalid."
            )
        result.append(HubManagedUserProfileHostState(
            machine_id=str(row[0]),
            hostname=str(row[1]),
            username=str(row[2]),
            ownership_mode=mode,
            profile_key=str(row[4] or ""),
            desired_revision=int(row[5] or 0),
            desired_sha256=desired_sha,
            observed_sha256=observed_sha,
            cached_profile_key=str(row[8] or ""),
            cached_revision=int(row[9] or 0),
            cached_sha256=cached_sha,
            audit_error=str(row[11] or ""),
            last_applied_revision=int(row[12] or 0),
            sync_enabled=bool(row[13]),
            reported_at=_aware(row[14]),
            detached_at=_aware(row[15]),
        ))
    return tuple(result)
