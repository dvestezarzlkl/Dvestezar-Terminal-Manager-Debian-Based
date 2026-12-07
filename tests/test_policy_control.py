from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest

from libs.app.policy_control import (
    PolicyControlError,
    clear_policy_decision,
    load_policy_decision,
    record_policy_rejection,
    sequence_diff,
)


class PolicyControlTests(unittest.TestCase):
    def test_rejection_roundtrip_and_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "decisions.json"
            recorded = record_policy_rejection(
                "firewall",
                "a" * 64,
                12,
                "Would remove maintenance access",
                path=path,
                decided_at=datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
            )
            self.assertTrue(recorded.matches("a" * 64, 12))
            loaded = load_policy_decision("firewall", path=path)
            self.assertEqual(loaded, recorded)
            self.assertTrue(clear_policy_decision("firewall", path=path))
            self.assertIsNone(load_policy_decision("firewall", path=path))
            self.assertFalse(clear_policy_decision("firewall", path=path))

    def test_rejection_requires_reason_and_valid_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "decisions.json"
            with self.assertRaises(PolicyControlError):
                record_policy_rejection("firewall", "x", 1, "reason", path=path)
            with self.assertRaises(PolicyControlError):
                record_policy_rejection("firewall", "b" * 64, 1, "", path=path)

    def test_sequence_diff_is_order_sensitive_and_bounded(self):
        diff = sequence_diff(
            ("ALLOW ssh", "ALLOW https", "DENY other"),
            ("ALLOW https", "ALLOW ssh", "ALLOW mqtt"),
            max_entries=3,
        )
        self.assertGreaterEqual(diff.total_changes, 3)
        self.assertEqual(len(diff.entries), 3)
        self.assertEqual({entry.operation for entry in diff.entries}, {"add", "remove"})
        self.assertEqual(diff.truncated, diff.total_changes > 3)

    def test_sequence_diff_no_change(self):
        diff = sequence_diff(("a", "b"), ("a", "b"))
        self.assertEqual(diff.total_changes, 0)
        self.assertEqual(diff.entries, ())
        self.assertFalse(diff.truncated)


if __name__ == "__main__":
    unittest.main()
