from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest
from uuid import UUID

from libs.app.break_glass import (
    BreakGlassError,
    BreakGlassExpiredError,
    BreakGlassNotActiveError,
    BreakGlassScope,
    MAX_USERNAME_LEN,
    audit_record,
    break_glass_username,
    build_grant,
    ensure_apply_window,
    grant_state,
    normalize_source_cidrs,
)


PUBLIC_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAITestPayload "
    "breakglass@example"
)
GRANT_ID = UUID("12345678-1234-5678-90ab-cdef12345678")
CREATED = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


def _grant(**overrides):
    args = {
        "grant_id": GRANT_ID,
        "scope": BreakGlassScope("host", machine_id="machine-1"),
        "public_key": PUBLIC_KEY,
        "source_cidrs": ["10.8.88.10/23", "2001:db8:1::25/64"],
        "requested_by": "jan.zednik",
        "reason": "Emergency recovery of SSH access",
        "created_at": CREATED,
        "expires_at": CREATED + timedelta(hours=2),
    }
    args.update(overrides)
    return build_grant(**args)


class BreakGlassModelTests(unittest.TestCase):
    def test_username_uses_full_uuid_entropy_with_linux_safe_length(self):
        username = break_glass_username(GRANT_ID)
        self.assertEqual(len(username), MAX_USERNAME_LEN)
        self.assertTrue(username.startswith("jb-bg-"))
        self.assertRegex(username, r"^[a-z0-9-]+$")
        self.assertNotEqual(
            username,
            break_glass_username(UUID("12345678-1234-5678-90ab-cdef12345679")),
        )

    def test_grant_normalizes_cidrs_and_uses_shared_key_fingerprint(self):
        grant = _grant()
        self.assertEqual(
            grant.source_cidrs,
            ("10.8.88.0/23", "2001:db8:1::/64"),
        )
        self.assertTrue(grant.key_fingerprint.startswith("SHA256:"))
        self.assertNotIn(PUBLIC_KEY, repr(grant))

    def test_cidr_allowlist_is_mandatory_and_cannot_be_anywhere(self):
        with self.assertRaisesRegex(BreakGlassError, "mandatory"):
            normalize_source_cidrs([])
        for cidr in ("0.0.0.0/0", "::/0"):
            with self.subTest(cidr=cidr), self.assertRaisesRegex(
                BreakGlassError,
                "unrestricted",
            ):
                normalize_source_cidrs([cidr])

    def test_public_key_options_are_rejected(self):
        with self.assertRaisesRegex(BreakGlassError, "options"):
            _grant(public_key='from="10.8.88.0/23" ' + PUBLIC_KEY)

    def test_scope_shapes_fail_closed(self):
        invalid = (
            BreakGlassScope("host"),
            BreakGlassScope("host", machine_id="m1", group_code="g1"),
            BreakGlassScope("group"),
            BreakGlassScope("all", machine_id="m1"),
            BreakGlassScope("future"),
        )
        for scope in invalid:
            with self.subTest(scope=scope), self.assertRaises(BreakGlassError):
                _grant(scope=scope)

    def test_ttl_is_positive_and_bounded(self):
        with self.assertRaisesRegex(BreakGlassError, "positive"):
            _grant(expires_at=CREATED)
        with self.assertRaisesRegex(BreakGlassError, "maximum"):
            _grant(expires_at=CREATED + timedelta(days=8))

    def test_expired_or_future_grant_never_enters_apply_window(self):
        grant = _grant()
        self.assertEqual(
            grant_state(grant, now=CREATED + timedelta(minutes=5)),
            "active",
        )
        with self.assertRaises(BreakGlassNotActiveError):
            ensure_apply_window(
                grant,
                now=CREATED - timedelta(seconds=1),
            )
        self.assertEqual(
            grant_state(grant, now=grant.expires_at),
            "expired",
        )
        with self.assertRaises(BreakGlassExpiredError):
            ensure_apply_window(grant, now=grant.expires_at)

    def test_apply_window_returns_only_remaining_ttl(self):
        grant = _grant()
        remaining = ensure_apply_window(
            grant,
            now=CREATED + timedelta(minutes=30),
        )
        self.assertEqual(remaining, 90 * 60)

    def test_audit_record_omits_public_key_material(self):
        grant = _grant(
            reason=" Emergency\n recovery   request ",
        )
        audit = audit_record(grant)
        self.assertNotIn("public_key", audit)
        self.assertNotIn(PUBLIC_KEY, repr(audit))
        self.assertEqual(audit["key_fingerprint"], grant.key_fingerprint)
        self.assertEqual(audit["reason"], "Emergency recovery request")
        self.assertEqual(audit["scope_kind"], "host")


if __name__ == "__main__":
    unittest.main()
