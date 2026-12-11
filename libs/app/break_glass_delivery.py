"""Apply a full Hub break-glass desired set through the local safety envelope."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Callable

from libs.app.break_glass import BreakGlassGrant, validate_grant
from libs.app.break_glass_local import (
    apply_staged_grant,
    revoke_local_grant,
    revoke_record_artifacts,
)
from libs.app.break_glass_store import (
    STATUS_ACTIVE,
    STATUS_APPLYING,
    STATUS_PENDING,
    load_store,
    reconcile_expired,
    stage_grant,
)


class BreakGlassDeliveryError(RuntimeError):
    pass


def reconcile_desired_grants(
    *,
    machine_id: str,
    grants: tuple[BreakGlassGrant, ...],
    now: datetime,
    store_path: Path | None = None,
    clock: Callable[[], datetime] | None = None,
) -> None:
    """Reconcile the Hub replacement desired set; partial work remains retryable."""
    desired: dict[str, BreakGlassGrant] = {}
    usernames: set[str] = set()
    for raw in grants:
        grant = validate_grant(raw)
        if grant.grant_id in desired:
            raise BreakGlassDeliveryError(
                "Duplicate break-glass grant_id in desired set."
            )
        if grant.username in usernames:
            raise BreakGlassDeliveryError(
                "Duplicate break-glass username in desired set."
            )
        if (
            grant.scope.kind == "host"
            and grant.scope.machine_id != machine_id
        ):
            raise BreakGlassDeliveryError(
                "Host-scoped break-glass grant belongs to another machine."
            )
        desired[grant.grant_id] = grant
        usernames.add(grant.username)

    # Revoke anything already expired before processing current central desired.
    expiry = reconcile_expired(
        machine_id=machine_id,
        now=now,
        revoke=revoke_record_artifacts,
        path=store_path,
    )
    if expiry.failed:
        raise BreakGlassDeliveryError(
            "Local break-glass expiry cleanup is incomplete."
        )

    for grant in desired.values():
        record = stage_grant(
            machine_id=machine_id,
            grant=grant,
            now=now,
            path=store_path,
        )
        if record.status in {
            STATUS_PENDING,
            STATUS_APPLYING,
            STATUS_ACTIVE,
        }:
            apply_staged_grant(
                machine_id=machine_id,
                grant_id=grant.grant_id,
                now=now,
                store_path=store_path,
                clock=clock,
            )

    current = load_store(
        store_path,
        expected_machine_id=machine_id,
    )
    for record in current.records:
        if record.status not in {
            STATUS_PENDING,
            STATUS_APPLYING,
            STATUS_ACTIVE,
        }:
            continue
        if record.grant.grant_id in desired:
            continue
        revoke_local_grant(
            machine_id=machine_id,
            grant_id=record.grant.grant_id,
            now=now,
            store_path=store_path,
        )
