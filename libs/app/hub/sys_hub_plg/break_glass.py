"""Hub provider for temporary break-glass access delivery/status."""
from __future__ import annotations

from datetime import datetime, timezone

from libs.app import cfg
from libs.app.break_glass import grant_from_document
from libs.app.break_glass_delivery import reconcile_desired_grants
from libs.app.break_glass_store import load_store
from libs.app.hub.models import (
    HubBreakGlassObservation,
    HubBreakGlassUpdate,
    HubContext,
    HubProviderSnapshot,
)


HUB_PROVIDER_KEY = "break_glass"


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    store = load_store(expected_machine_id=context.machine_id)
    items = tuple(
        HubBreakGlassObservation(
            grant_id=record.grant.grant_id,
            username=record.grant.username,
            key_fingerprint=record.grant.key_fingerprint,
            status=record.status,
            expires_at=record.grant.expires_at,
            applied_at=record.applied_at,
            completed_at=record.completed_at,
            last_error=record.last_error,
        )
        for record in store.records
    )
    return HubProviderSnapshot(
        source_key=HUB_PROVIDER_KEY,
        dataset="break_glass",
        items=items,
        min_schema_version=15,
    )


def hub_apply_remote(updates) -> None:
    if len(updates) != 1 or not isinstance(
        updates[0], HubBreakGlassUpdate
    ):
        raise ValueError(
            "Break-glass provider expects exactly one replacement update."
        )
    update = updates[0]
    machine_id = str(
        getattr(getattr(cfg, "machineInfo", None), "machine_id", "")
        or ""
    ).strip()
    if not machine_id:
        raise ValueError(
            "Cannot apply break-glass update without local machine_id."
        )
    if update.machine_id != machine_id:
        raise ValueError(
            "Break-glass update belongs to another machine."
        )
    grants = tuple(
        grant_from_document(document)
        for document in update.grants
    )
    reconcile_desired_grants(
        machine_id=machine_id,
        grants=grants,
        now=datetime.now(timezone.utc),
    )
