"""Audit-only Hub provider for centrally assigned user profiles."""
from __future__ import annotations

from libs.app.hub.managed_user_profile_cache import (
    ManagedUserProfileCacheError,
    apply_hub_update,
    load_cache,
)
from libs.app.hub.managed_user_profiles import managed_user_profile_hash
from libs.app.hub.models import (
    HubContext,
    HubManagedUserProfileObservation,
    HubProviderSnapshot,
)
from libs.app.identity_user_template import export_user_template


HUB_PROVIDER_KEY = "managed_user_profiles"


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    cache = load_cache()
    if cache.machine_id and cache.machine_id != context.machine_id:
        raise ManagedUserProfileCacheError(
            "Managed user profile cache belongs to another machine."
        )
    observations: list[HubManagedUserProfileObservation] = []
    for assignment in cache.assignments:
        observed_sha256 = ""
        audit_error = ""
        try:
            live = export_user_template(assignment.username)
            observed_sha256 = managed_user_profile_hash(
                live,
                require_portable=False,
            )
        except Exception as exc:
            audit_error = f"{type(exc).__name__}: {exc}"[:255]
        observations.append(HubManagedUserProfileObservation(
            username=assignment.username,
            cached_profile_key=assignment.profile_key,
            cached_revision=assignment.revision,
            cached_sha256=assignment.state_sha256,
            observed_sha256=observed_sha256,
            audit_error=audit_error,
            last_applied_revision=0,
            detach_requested=(
                assignment.username in cache.detach_requests
            ),
        ))
    return HubProviderSnapshot(
        source_key=HUB_PROVIDER_KEY,
        dataset="managed_user_profiles",
        items=tuple(observations),
        min_schema_version=14,
    )


def hub_apply_remote(updates) -> None:
    if len(updates) != 1:
        raise ValueError(
            "Managed user profile provider expects exactly one cache update."
        )
    apply_hub_update(updates[0])
