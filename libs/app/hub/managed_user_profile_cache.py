"""Audit-only local cache for Hub Managed User Profiles.

Applying a Hub update here means replacing a validated 0600 desired-profile
cache. It never mutates Unix users, SSH policy, authorized_keys or TOTP state.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Mapping

from libs.JBLibs.helper import getConfigPath
from libs.app import g_def as defs
from libs.app.hub.managed_user_profiles import (
    managed_user_profile_hash,
    validate_hub_safe_template,
)
from libs.app.hub.models import (
    HubManagedUserProfileDesired,
    HubManagedUserProfilesUpdate,
)


CACHE_NAME = "managed_user_profiles_hub_cache.json"
CACHE_VERSION = 1


class ManagedUserProfileCacheError(ValueError):
    pass


@dataclass(frozen=True)
class ManagedUserProfileCache:
    machine_id: str = ""
    assignments: tuple[HubManagedUserProfileDesired, ...] = ()
    detach_requests: tuple[str, ...] = ()


def cache_path(*, create_dir: bool = False) -> Path:
    return getConfigPath(
        configName=CACHE_NAME,
        appName=defs.APP_NAME,
        fromEtc=defs.CONFIG_ETC,
        createIfNotExist=create_dir,
    )


def _assignment_from_raw(raw: Mapping[str, Any]) -> HubManagedUserProfileDesired:
    try:
        username = str(raw["username"])
        ownership_mode = str(raw["ownership_mode"])
        profile_key = str(raw["profile_key"])
        revision = int(raw["revision"])
        state_sha256 = str(raw["state_sha256"])
        document = raw["document"]
    except (KeyError, TypeError, ValueError) as exc:
        raise ManagedUserProfileCacheError(
            "Invalid managed user profile cache assignment."
        ) from exc
    if ownership_mode not in {"TEMPLATE-AUDIT", "TEMPLATE-SYNC"}:
        raise ManagedUserProfileCacheError("Invalid cached profile ownership mode.")
    if revision <= 0 or not profile_key:
        raise ManagedUserProfileCacheError("Invalid cached profile revision.")
    if not isinstance(document, Mapping):
        raise ManagedUserProfileCacheError("Cached profile document must be an object.")
    actual_user = validate_hub_safe_template(document, require_portable=True)
    if actual_user != username:
        raise ManagedUserProfileCacheError("Cached profile username mismatch.")
    actual_hash = managed_user_profile_hash(document)
    if actual_hash != state_sha256:
        raise ManagedUserProfileCacheError("Cached profile state hash mismatch.")
    return HubManagedUserProfileDesired(
        username=username,
        ownership_mode=ownership_mode,
        profile_key=profile_key,
        revision=revision,
        state_sha256=state_sha256,
        document=document,
    )


def load_cache(path: Path | None = None) -> ManagedUserProfileCache:
    target = path or cache_path(create_dir=False)
    if not target.exists():
        return ManagedUserProfileCache()
    if target.is_symlink() or not target.is_file():
        raise ManagedUserProfileCacheError(
            f"Unsafe managed profile cache path: {target}"
        )
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManagedUserProfileCacheError(
            "Cannot read managed user profile cache."
        ) from exc
    if not isinstance(raw, dict) or raw.get("version") != CACHE_VERSION:
        raise ManagedUserProfileCacheError(
            "Unsupported managed user profile cache."
        )
    machine_id = str(raw.get("machine_id") or "")
    items = raw.get("assignments", [])
    detach_requests_raw = raw.get("detach_requests", [])
    if not isinstance(items, list):
        raise ManagedUserProfileCacheError(
            "Managed user profile assignments must be an array."
        )
    if not isinstance(detach_requests_raw, list) or not all(
        isinstance(item, str) and item for item in detach_requests_raw
    ):
        raise ManagedUserProfileCacheError(
            "Managed user profile detach_requests must be a string array."
        )
    assignments = tuple(_assignment_from_raw(item) for item in items)
    users = [item.username for item in assignments]
    if len(users) != len(set(users)):
        raise ManagedUserProfileCacheError(
            "Duplicate managed user profile cache username."
        )
    detach_requests = tuple(dict.fromkeys(detach_requests_raw))
    unknown_detach = sorted(set(detach_requests) - set(users))
    if unknown_detach:
        raise ManagedUserProfileCacheError(
            "Detach request has no cached managed profile assignment."
        )
    return ManagedUserProfileCache(machine_id, assignments, detach_requests)


def save_cache(
    cache: ManagedUserProfileCache,
    path: Path | None = None,
) -> Path:
    target = path or cache_path(create_dir=True)
    if target.exists() and (target.is_symlink() or not target.is_file()):
        raise ManagedUserProfileCacheError(
            f"Unsafe managed profile cache path: {target}"
        )
    target.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if target.parent.is_symlink() or not target.parent.is_dir():
        raise ManagedUserProfileCacheError(
            f"Unsafe managed profile cache directory: {target.parent}"
        )
    assignments = tuple(_assignment_from_raw({
        "username": item.username,
        "ownership_mode": item.ownership_mode,
        "profile_key": item.profile_key,
        "revision": item.revision,
        "state_sha256": item.state_sha256,
        "document": item.document,
    }) for item in cache.assignments)
    users = {item.username for item in assignments}
    detach_requests = tuple(dict.fromkeys(cache.detach_requests))
    if any(
        not isinstance(item, str) or not item or item not in users
        for item in detach_requests
    ):
        raise ManagedUserProfileCacheError(
            "Detach request has no cached managed profile assignment."
        )
    payload = json.dumps({
        "version": CACHE_VERSION,
        "machine_id": cache.machine_id,
        "detach_requests": list(detach_requests),
        "assignments": [
            {
                "username": item.username,
                "ownership_mode": item.ownership_mode,
                "profile_key": item.profile_key,
                "revision": item.revision,
                "state_sha256": item.state_sha256,
                "document": item.document,
            }
            for item in assignments
        ],
    }, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=target.name + ".",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    finally:
        if tmp.exists():
            tmp.unlink()
    return target


def apply_hub_update(update: HubManagedUserProfilesUpdate) -> None:
    if not isinstance(update, HubManagedUserProfilesUpdate):
        raise ManagedUserProfileCacheError(
            "Invalid Hub managed user profiles update."
        )
    machine_id = str(update.machine_id or "").strip()
    if not machine_id:
        raise ManagedUserProfileCacheError(
            "Managed user profile update has no machine_id."
        )
    save_cache(ManagedUserProfileCache(
        machine_id=machine_id,
        assignments=tuple(update.assignments),
        detach_requests=(),
    ))


def request_detach(
    username: str,
    path: Path | None = None,
) -> Path:
    user = str(username or "").strip()
    if not user:
        raise ManagedUserProfileCacheError("Detach username is required.")
    target = path or cache_path(create_dir=True)
    current = load_cache(target)
    if not any(item.username == user for item in current.assignments):
        raise ManagedUserProfileCacheError(
            "User has no cached Hub managed profile assignment."
        )
    requested = tuple(dict.fromkeys((*current.detach_requests, user)))
    return save_cache(
        ManagedUserProfileCache(
            machine_id=current.machine_id,
            assignments=current.assignments,
            detach_requests=requested,
        ),
        target,
    )
