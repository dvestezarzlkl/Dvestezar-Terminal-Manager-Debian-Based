from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import stat
import tempfile
import unittest
from uuid import UUID

from libs.app.break_glass import BreakGlassScope, build_grant
from libs.app.break_glass_store import (
    BreakGlassStoreError,
    STATUS_ACTIVE,
    STATUS_APPLYING,
    STATUS_PENDING,
    STATUS_REJECTED_EXPIRED,
    STATUS_REVOKED,
    begin_apply,
    load_store,
    mark_active,
    mark_live_error,
    mark_revoked,
    reconcile_expired,
    stage_grant,
)


PUBLIC_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
    "breakglass@example"
)
CREATED = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


def _grant(
    grant_id="12345678-1234-5678-90ab-cdef12345678",
    *,
    created=CREATED,
    expires=None,
):
    return build_grant(
        grant_id=UUID(grant_id),
        scope=BreakGlassScope("host", machine_id="machine-1"),
        public_key=PUBLIC_KEY,
        source_cidrs=["10.8.88.0/23"],
        requested_by="jan.zednik",
        reason="Emergency recovery",
        created_at=created,
        expires_at=expires or (created + timedelta(hours=2)),
    )


class BreakGlassStoreTests(unittest.TestCase):
    def test_stage_is_atomic_0600_machine_bound_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            first = stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            second = stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=2),
                path=path,
            )
            self.assertEqual(first.status, STATUS_PENDING)
            self.assertEqual(first, second)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            loaded = load_store(path, expected_machine_id="machine-1")
            self.assertEqual(len(loaded.records), 1)
            with self.assertRaisesRegex(BreakGlassStoreError, "another machine"):
                load_store(path, expected_machine_id="machine-2")

    def test_expired_delivery_is_recorded_but_never_enters_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            record = stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=grant.expires_at,
                path=path,
            )
            self.assertEqual(record.status, STATUS_REJECTED_EXPIRED)
            with self.assertRaises(Exception):
                begin_apply(
                    machine_id="machine-1",
                    grant_id=grant.grant_id,
                    now=grant.expires_at,
                    path=path,
                )

    def test_apply_intent_is_persisted_before_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            applying = begin_apply(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                now=CREATED + timedelta(minutes=2),
                path=path,
            )
            self.assertEqual(applying.status, STATUS_APPLYING)
            reread = load_store(path, expected_machine_id="machine-1")
            self.assertEqual(reread.records[0].status, STATUS_APPLYING)

            active = mark_active(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                applied_at=CREATED + timedelta(minutes=3),
                path=path,
            )
            self.assertEqual(active.status, STATUS_ACTIVE)
            self.assertIsNotNone(active.applied_at)

    def test_pending_expiry_never_calls_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            calls = []
            result = reconcile_expired(
                machine_id="machine-1",
                now=grant.expires_at,
                revoke=lambda record: calls.append(record),
                path=path,
            )
            self.assertEqual(result.rejected_expired, 1)
            self.assertEqual(result.revoked, 0)
            self.assertEqual(calls, [])
            self.assertEqual(
                load_store(path, expected_machine_id="machine-1").records[0].status,
                STATUS_REJECTED_EXPIRED,
            )

    def test_crashed_applying_state_is_revoked_after_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            begin_apply(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                now=CREATED + timedelta(minutes=2),
                path=path,
            )
            calls = []
            result = reconcile_expired(
                machine_id="machine-1",
                now=grant.expires_at + timedelta(seconds=1),
                revoke=lambda record: calls.append(record.grant.username),
                path=path,
            )
            self.assertEqual(result.revoked, 1)
            self.assertEqual(len(calls), 1)
            self.assertEqual(
                load_store(path, expected_machine_id="machine-1").records[0].status,
                STATUS_REVOKED,
            )

    def test_revoke_failure_stays_live_and_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            begin_apply(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                now=CREATED + timedelta(minutes=2),
                path=path,
            )
            mark_active(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                applied_at=CREATED + timedelta(minutes=3),
                path=path,
            )

            def fail(_record):
                raise RuntimeError("offline cleanup failed")

            failed = reconcile_expired(
                machine_id="machine-1",
                now=grant.expires_at,
                revoke=fail,
                path=path,
            )
            self.assertEqual(failed.failed, 1)
            row = load_store(path, expected_machine_id="machine-1").records[0]
            self.assertEqual(row.status, STATUS_ACTIVE)
            self.assertEqual(row.last_error, "RuntimeError")

            recovered = reconcile_expired(
                machine_id="machine-1",
                now=grant.expires_at + timedelta(seconds=30),
                revoke=lambda _record: None,
                path=path,
            )
            self.assertEqual(recovered.revoked, 1)
            row = load_store(path, expected_machine_id="machine-1").records[0]
            self.assertEqual(row.status, STATUS_REVOKED)
            self.assertEqual(row.last_error, "")

    def test_live_error_preserves_applying_state_for_cleanup_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            begin_apply(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                now=CREATED + timedelta(minutes=2),
                path=path,
            )
            failed = mark_live_error(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                error_type="RuntimeError",
                path=path,
            )
            self.assertEqual(failed.status, STATUS_APPLYING)
            self.assertEqual(failed.last_error, "RuntimeError")

    def test_mark_revoked_is_terminal_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "grants.json"
            grant = _grant()
            stage_grant(
                machine_id="machine-1",
                grant=grant,
                now=CREATED + timedelta(minutes=1),
                path=path,
            )
            first = mark_revoked(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                completed_at=CREATED + timedelta(minutes=2),
                path=path,
            )
            second = mark_revoked(
                machine_id="machine-1",
                grant_id=grant.grant_id,
                completed_at=CREATED + timedelta(minutes=3),
                path=path,
            )
            self.assertEqual(first.status, STATUS_REVOKED)
            self.assertEqual(second.completed_at, first.completed_at)


if __name__ == "__main__":
    unittest.main()
