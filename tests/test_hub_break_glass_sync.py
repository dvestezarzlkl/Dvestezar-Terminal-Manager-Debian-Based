from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from libs.app.break_glass import (
    BreakGlassScope,
    build_grant,
    grant_to_document,
)
from libs.app.break_glass_store import LocalBreakGlassRecord, STATUS_ACTIVE
from libs.app.hub.models import HubBreakGlassUpdate
from libs.app.hub.sys_hub_plg import break_glass as provider


NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
PUBLIC_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
    "breakglass@example"
)


def _grant():
    return build_grant(
        grant_id=UUID("12345678-1234-5678-90ab-cdef12345678"),
        scope=BreakGlassScope("host", machine_id="machine-1"),
        public_key=PUBLIC_KEY,
        source_cidrs=["10.8.88.0/23"],
        requested_by="issuer",
        reason="Emergency",
        created_at=NOW,
        expires_at=NOW + timedelta(hours=2),
    )


class BreakGlassHubProviderTests(unittest.TestCase):
    def test_collect_reports_sanitized_state_without_public_key_or_reason(self):
        grant = _grant()
        record = LocalBreakGlassRecord(
            grant=grant,
            status=STATUS_ACTIVE,
            applied_at=NOW + timedelta(minutes=1),
        )
        with patch.object(
            provider,
            "load_store",
            return_value=SimpleNamespace(records=(record,)),
        ):
            snapshot = provider.hub_collect(
                SimpleNamespace(machine_id="machine-1")
            )
        self.assertEqual(snapshot.min_schema_version, 15)
        self.assertEqual(snapshot.dataset, "break_glass")
        item = snapshot.items[0]
        self.assertEqual(item.grant_id, grant.grant_id)
        self.assertEqual(item.key_fingerprint, grant.key_fingerprint)
        self.assertFalse(hasattr(item, "public_key"))
        self.assertFalse(hasattr(item, "reason"))

    def test_apply_rejects_foreign_machine_before_local_reconcile(self):
        grant = _grant()
        update = HubBreakGlassUpdate(
            machine_id="machine-2",
            generated_at=NOW,
            grants=(dict(grant_to_document(grant)),),
        )
        with (
            patch.object(
                provider.cfg,
                "machineInfo",
                SimpleNamespace(machine_id="machine-1"),
            ),
            patch.object(
                provider,
                "reconcile_desired_grants",
            ) as reconcile,
        ):
            with self.assertRaisesRegex(
                ValueError,
                "another machine",
            ):
                provider.hub_apply_remote((update,))
        reconcile.assert_not_called()

    def test_apply_parses_central_documents_and_uses_replacement_reconcile(self):
        grant = _grant()
        update = HubBreakGlassUpdate(
            machine_id="machine-1",
            generated_at=NOW,
            grants=(dict(grant_to_document(grant)),),
        )
        with (
            patch.object(
                provider.cfg,
                "machineInfo",
                SimpleNamespace(machine_id="machine-1"),
            ),
            patch.object(
                provider,
                "reconcile_desired_grants",
            ) as reconcile,
        ):
            provider.hub_apply_remote((update,))
        args = reconcile.call_args.kwargs
        self.assertEqual(args["machine_id"], "machine-1")
        self.assertEqual(args["grants"][0], grant)


if __name__ == "__main__":
    unittest.main()
