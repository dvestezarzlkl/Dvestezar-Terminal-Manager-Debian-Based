from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from libs.app.break_glass import BreakGlassScope, build_grant
from libs.app import break_glass_delivery as delivery
from libs.app.break_glass_store import (
    STATUS_ACTIVE,
    STATUS_PENDING,
    STATUS_REVOKED,
)


NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
PUBLIC_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
    "breakglass@example"
)


def _grant(
    value="12345678-1234-5678-90ab-cdef12345678",
    *,
    scope=None,
):
    return build_grant(
        grant_id=UUID(value),
        scope=scope or BreakGlassScope("host", machine_id="machine-1"),
        public_key=PUBLIC_KEY,
        source_cidrs=["10.8.88.0/23"],
        requested_by="issuer",
        reason="Emergency",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=2),
    )


class BreakGlassDeliveryTests(unittest.TestCase):
    def test_new_desired_grant_is_staged_then_applied(self):
        grant = _grant()
        pending = SimpleNamespace(
            grant=grant,
            status=STATUS_PENDING,
        )
        with (
            patch.object(delivery, "ensure_expiry_timer") as timer,
            patch.object(
                delivery,
                "break_glass_lock",
                return_value=nullcontext(),
            ) as lifecycle_lock,
            patch.object(
                delivery,
                "reconcile_expired",
                return_value=SimpleNamespace(failed=0),
            ),
            patch.object(delivery, "stage_grant", return_value=pending) as stage,
            patch.object(delivery, "_apply_staged_grant_locked") as apply,
            patch.object(
                delivery,
                "load_store",
                return_value=SimpleNamespace(records=()),
            ),
        ):
            delivery.reconcile_desired_grants(
                machine_id="machine-1",
                grants=(grant,),
                now=NOW + timedelta(minutes=1),
            )
        timer.assert_called_once_with()
        lifecycle_lock.assert_called_once_with()
        stage.assert_called_once()
        apply.assert_called_once()

    def test_missing_from_replacement_set_revokes_only_live_grants(self):
        old = _grant()
        terminal = _grant("12345678-1234-5678-90ab-cdef12345679")
        store = SimpleNamespace(records=(
            SimpleNamespace(grant=old, status=STATUS_ACTIVE),
            SimpleNamespace(grant=terminal, status=STATUS_REVOKED),
        ))
        with (
            patch.object(delivery, "ensure_expiry_timer") as timer,
            patch.object(
                delivery,
                "break_glass_lock",
                return_value=nullcontext(),
            ) as lifecycle_lock,
            patch.object(
                delivery,
                "reconcile_expired",
                return_value=SimpleNamespace(failed=0),
            ),
            patch.object(delivery, "load_store", return_value=store),
            patch.object(delivery, "_revoke_local_grant_locked") as revoke,
        ):
            delivery.reconcile_desired_grants(
                machine_id="machine-1",
                grants=(),
                now=NOW + timedelta(minutes=1),
            )
        revoke.assert_called_once()
        self.assertEqual(
            revoke.call_args.kwargs["grant_id"],
            old.grant_id,
        )

    def test_host_scope_for_other_machine_is_rejected_before_mutation(self):
        grant = _grant(
            scope=BreakGlassScope("host", machine_id="machine-2")
        )
        with (
            patch.object(delivery, "stage_grant") as stage,
            patch.object(delivery, "ensure_expiry_timer") as timer,
        ):
            with self.assertRaisesRegex(
                delivery.BreakGlassDeliveryError,
                "another machine",
            ):
                delivery.reconcile_desired_grants(
                    machine_id="machine-1",
                    grants=(grant,),
                    now=NOW,
                )
        stage.assert_not_called()
        timer.assert_not_called()

    def test_expiry_cleanup_failure_blocks_new_desired_apply(self):
        grant = _grant()
        with (
            patch.object(delivery, "ensure_expiry_timer") as timer,
            patch.object(
                delivery,
                "break_glass_lock",
                return_value=nullcontext(),
            ) as lifecycle_lock,
            patch.object(
                delivery,
                "reconcile_expired",
                return_value=SimpleNamespace(failed=1),
            ),
            patch.object(delivery, "stage_grant") as stage,
        ):
            with self.assertRaisesRegex(
                delivery.BreakGlassDeliveryError,
                "expiry cleanup",
            ):
                delivery.reconcile_desired_grants(
                    machine_id="machine-1",
                    grants=(grant,),
                    now=NOW,
                )
        timer.assert_called_once_with()
        lifecycle_lock.assert_called_once_with()
        stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
