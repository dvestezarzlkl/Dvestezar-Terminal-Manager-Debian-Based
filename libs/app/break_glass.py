"""Typed security model for temporary SysApps break-glass SSH grants.

This module is pure validation/state logic. It does not create users, write
authorized_keys, change sshd, contact Hub or manage systemd units.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import base64
import ipaddress
import re
from typing import Any, Mapping
from uuid import UUID

from libs.JBLibs.ssh_security import parse_authorized_key_line


SCOPE_HOST = "host"
SCOPE_GROUP = "group"
SCOPE_ALL = "all"
SCOPE_KINDS = frozenset({SCOPE_HOST, SCOPE_GROUP, SCOPE_ALL})

USERNAME_PREFIX = "jb-bg-"
MAX_USERNAME_LEN = 32
MAX_REQUESTER_LEN = 128
MAX_REASON_LEN = 1024
MAX_SCOPE_VALUE_LEN = 128
MAX_SOURCE_CIDRS = 64
MAX_TTL = timedelta(days=7)

_GRANT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class BreakGlassError(ValueError):
    pass


class BreakGlassExpiredError(BreakGlassError):
    pass


class BreakGlassNotActiveError(BreakGlassError):
    pass


@dataclass(frozen=True)
class BreakGlassScope:
    kind: str
    machine_id: str = ""
    group_code: str = ""


@dataclass(frozen=True)
class BreakGlassGrant:
    grant_id: str
    username: str
    scope: BreakGlassScope
    public_key: str = field(repr=False)
    key_fingerprint: str
    source_cidrs: tuple[str, ...]
    requested_by: str
    reason: str = field(repr=False)
    created_at: datetime
    expires_at: datetime

    @property
    def ttl(self) -> timedelta:
        return self.expires_at - self.created_at


def _utc(value: datetime, label: str) -> datetime:
    if not isinstance(value, datetime):
        raise BreakGlassError(f"{label} must be a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise BreakGlassError(f"{label} must be timezone-aware.")
    return value.astimezone(timezone.utc)


def _plain_text(
    value: str,
    label: str,
    *,
    max_len: int,
    collapse_whitespace: bool = False,
) -> str:
    if not isinstance(value, str):
        raise BreakGlassError(f"{label} must be text.")
    text = " ".join(value.split()) if collapse_whitespace else value.strip()
    if not text:
        raise BreakGlassError(f"{label} must not be empty.")
    if len(text) > max_len:
        raise BreakGlassError(f"{label} is too long.")
    if _CONTROL_RE.search(text):
        raise BreakGlassError(f"{label} contains control characters.")
    return text


def normalize_grant_id(value: str | UUID) -> str:
    try:
        grant_id = value.hex if isinstance(value, UUID) else UUID(str(value)).hex
    except (ValueError, AttributeError, TypeError) as exc:
        raise BreakGlassError("Invalid break-glass grant_id.") from exc
    if not _GRANT_ID_RE.fullmatch(grant_id):
        raise BreakGlassError("Invalid break-glass grant_id.")
    return grant_id


def break_glass_username(grant_id: str | UUID) -> str:
    normalized = normalize_grant_id(grant_id)
    encoded = base64.b32encode(bytes.fromhex(normalized)).decode("ascii")
    username = USERNAME_PREFIX + encoded.rstrip("=").lower()
    if len(username) != MAX_USERNAME_LEN:
        raise BreakGlassError("Derived break-glass username length is invalid.")
    return username


def normalize_scope(scope: BreakGlassScope) -> BreakGlassScope:
    if not isinstance(scope, BreakGlassScope):
        raise BreakGlassError("Invalid break-glass scope.")
    kind = str(scope.kind or "").strip().lower()
    if kind not in SCOPE_KINDS:
        raise BreakGlassError("Break-glass scope must be host, group or all.")

    machine_id = str(scope.machine_id or "").strip()
    group_code = str(scope.group_code or "").strip()
    if kind == SCOPE_HOST:
        if not machine_id or group_code:
            raise BreakGlassError("Host scope requires machine_id only.")
        machine_id = _plain_text(
            machine_id,
            "scope.machine_id",
            max_len=MAX_SCOPE_VALUE_LEN,
        )
        return BreakGlassScope(kind, machine_id=machine_id)
    if kind == SCOPE_GROUP:
        if not group_code or machine_id:
            raise BreakGlassError("Group scope requires group_code only.")
        group_code = _plain_text(
            group_code,
            "scope.group_code",
            max_len=MAX_SCOPE_VALUE_LEN,
        )
        return BreakGlassScope(kind, group_code=group_code)
    if machine_id or group_code:
        raise BreakGlassError("All scope cannot carry host/group identity.")
    return BreakGlassScope(SCOPE_ALL)


def normalize_public_key(value: str) -> tuple[str, str]:
    if not isinstance(value, str):
        raise BreakGlassError("Break-glass public key must be text.")
    line = value.strip()
    if not line or "\n" in line or "\r" in line:
        raise BreakGlassError("Break-glass public key must contain exactly one line.")
    parsed = parse_authorized_key_line(line)
    if parsed is None or not parsed.valid:
        raise BreakGlassError("Break-glass public key is invalid.")
    if parsed.options:
        raise BreakGlassError(
            "Break-glass public key options are not allowed; "
            "CIDR restrictions belong to managed SSH policy."
        )
    return parsed.line, parsed.fingerprint


def normalize_source_cidrs(values: Any) -> tuple[str, ...]:
    if not isinstance(values, (list, tuple)):
        raise BreakGlassError("Break-glass source CIDRs must be an array.")
    if not values:
        raise BreakGlassError("Break-glass source CIDR allowlist is mandatory.")
    if len(values) > MAX_SOURCE_CIDRS:
        raise BreakGlassError("Too many break-glass source CIDRs.")

    networks: dict[tuple[int, int, int], str] = {}
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            raise BreakGlassError("Invalid break-glass source CIDR.")
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as exc:
            raise BreakGlassError(
                f"Invalid break-glass source CIDR: {raw!r}."
            ) from exc
        if network.prefixlen == 0:
            raise BreakGlassError(
                "Break-glass source CIDR cannot be unrestricted /0."
            )
        key = (network.version, int(network.network_address), network.prefixlen)
        networks[key] = str(network)
    return tuple(networks[key] for key in sorted(networks))


def build_grant(
    *,
    grant_id: str | UUID,
    scope: BreakGlassScope,
    public_key: str,
    source_cidrs: list[str] | tuple[str, ...],
    requested_by: str,
    reason: str,
    created_at: datetime,
    expires_at: datetime,
) -> BreakGlassGrant:
    normalized_id = normalize_grant_id(grant_id)
    normalized_scope = normalize_scope(scope)
    key_line, fingerprint = normalize_public_key(public_key)
    cidrs = normalize_source_cidrs(source_cidrs)
    requester = _plain_text(
        requested_by,
        "requested_by",
        max_len=MAX_REQUESTER_LEN,
    )
    normalized_reason = _plain_text(
        reason,
        "reason",
        max_len=MAX_REASON_LEN,
        collapse_whitespace=True,
    )
    created = _utc(created_at, "created_at")
    expires = _utc(expires_at, "expires_at")
    ttl = expires - created
    if ttl <= timedelta(0):
        raise BreakGlassError("Break-glass TTL must be positive.")
    if ttl > MAX_TTL:
        raise BreakGlassError(
            f"Break-glass TTL exceeds maximum {MAX_TTL.days} days."
        )

    return BreakGlassGrant(
        grant_id=normalized_id,
        username=break_glass_username(normalized_id),
        scope=normalized_scope,
        public_key=key_line,
        key_fingerprint=fingerprint,
        source_cidrs=cidrs,
        requested_by=requester,
        reason=normalized_reason,
        created_at=created,
        expires_at=expires,
    )


def validate_grant(grant: BreakGlassGrant) -> BreakGlassGrant:
    if not isinstance(grant, BreakGlassGrant):
        raise BreakGlassError("Invalid break-glass grant.")
    normalized = build_grant(
        grant_id=grant.grant_id,
        scope=grant.scope,
        public_key=grant.public_key,
        source_cidrs=grant.source_cidrs,
        requested_by=grant.requested_by,
        reason=grant.reason,
        created_at=grant.created_at,
        expires_at=grant.expires_at,
    )
    if grant.username != normalized.username:
        raise BreakGlassError("Break-glass username does not match grant_id.")
    if grant.key_fingerprint != normalized.key_fingerprint:
        raise BreakGlassError("Break-glass public-key fingerprint mismatch.")
    return normalized


def grant_state(
    grant: BreakGlassGrant,
    *,
    now: datetime,
) -> str:
    current = _utc(now, "now")
    item = validate_grant(grant)
    if current < item.created_at:
        return "pending"
    if current >= item.expires_at:
        return "expired"
    return "active"


def ensure_apply_window(
    grant: BreakGlassGrant,
    *,
    now: datetime,
) -> int:
    """Fail closed before account mutation and return remaining whole seconds."""
    current = _utc(now, "now")
    item = validate_grant(grant)
    if current < item.created_at:
        raise BreakGlassNotActiveError(
            "Break-glass grant is not active yet."
        )
    if current >= item.expires_at:
        raise BreakGlassExpiredError(
            "Break-glass grant already expired; it must not be applied."
        )
    return max(1, int((item.expires_at - current).total_seconds()))


def audit_record(grant: BreakGlassGrant) -> Mapping[str, Any]:
    """Return audit-safe metadata; intentionally omit public key material."""
    item = validate_grant(grant)
    return {
        "grant_id": item.grant_id,
        "username": item.username,
        "scope_kind": item.scope.kind,
        "machine_id": item.scope.machine_id,
        "group_code": item.scope.group_code,
        "source_cidrs": item.source_cidrs,
        "requested_by": item.requested_by,
        "reason": item.reason,
        "key_fingerprint": item.key_fingerprint,
        "created_at": item.created_at.isoformat(),
        "expires_at": item.expires_at.isoformat(),
    }


def grant_to_document(grant: BreakGlassGrant) -> Mapping[str, Any]:
    """Serialize a validated grant for trusted Hub/local 0600 persistence."""
    item = validate_grant(grant)
    return {
        "grant_id": item.grant_id,
        "username": item.username,
        "scope": {
            "kind": item.scope.kind,
            "machine_id": item.scope.machine_id,
            "group_code": item.scope.group_code,
        },
        "public_key": item.public_key,
        "key_fingerprint": item.key_fingerprint,
        "source_cidrs": list(item.source_cidrs),
        "requested_by": item.requested_by,
        "reason": item.reason,
        "created_at": item.created_at.isoformat(),
        "expires_at": item.expires_at.isoformat(),
    }


def _document_datetime(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise BreakGlassError(f"{label} must be an ISO datetime string.")
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise BreakGlassError(f"{label} is not a valid ISO datetime.") from exc
    return _utc(parsed, label)


def grant_from_document(raw: Mapping[str, Any]) -> BreakGlassGrant:
    if not isinstance(raw, Mapping):
        raise BreakGlassError("Break-glass grant document must be an object.")
    allowed = {
        "grant_id",
        "username",
        "scope",
        "public_key",
        "key_fingerprint",
        "source_cidrs",
        "requested_by",
        "reason",
        "created_at",
        "expires_at",
    }
    extra = set(raw) - allowed
    missing = allowed - set(raw)
    if extra or missing:
        detail = []
        if extra:
            detail.append("unsupported=" + ",".join(sorted(extra)))
        if missing:
            detail.append("missing=" + ",".join(sorted(missing)))
        raise BreakGlassError(
            "Invalid break-glass grant document fields: " + "; ".join(detail)
        )

    scope_raw = raw["scope"]
    if not isinstance(scope_raw, Mapping):
        raise BreakGlassError("Break-glass scope document must be an object.")
    scope_allowed = {"kind", "machine_id", "group_code"}
    if set(scope_raw) - scope_allowed:
        raise BreakGlassError("Unsupported break-glass scope document fields.")

    grant = build_grant(
        grant_id=str(raw["grant_id"]),
        scope=BreakGlassScope(
            kind=str(scope_raw.get("kind") or ""),
            machine_id=str(scope_raw.get("machine_id") or ""),
            group_code=str(scope_raw.get("group_code") or ""),
        ),
        public_key=str(raw["public_key"]),
        source_cidrs=raw["source_cidrs"],
        requested_by=str(raw["requested_by"]),
        reason=str(raw["reason"]),
        created_at=_document_datetime(raw["created_at"], "created_at"),
        expires_at=_document_datetime(raw["expires_at"], "expires_at"),
    )
    if str(raw["username"]) != grant.username:
        raise BreakGlassError("Stored break-glass username does not match grant_id.")
    if str(raw["key_fingerprint"]) != grant.key_fingerprint:
        raise BreakGlassError("Stored break-glass key fingerprint does not match.")
    return grant
