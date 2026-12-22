from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest

from libs.app.scheduler_outcome import acknowledge, failure, has_pending, pending, queue


class SchedulerOutcomeTests(unittest.TestCase):
    def test_retry_retains_one_immutable_event_until_acknowledged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "outbox"
            options = {"directory": directory, "owner_uid": os.getuid()}
            sent = failure("2.26.18", "b" * 40, "2.26.17", "a" * 40, "failed", "setup", "verified")
            self.assertFalse(has_pending(**options))
            queue(sent, **options)
            queue(replace(sent, reason="dependency-check"), **options)
            self.assertEqual(pending(**options), (sent,))
            self.assertTrue(has_pending(**options))
            self.assertEqual((directory / (sent.token + ".json")).stat().st_mode & 0o777, 0o600)
            acknowledge(replace(sent, reason="unknown"), **options)
            self.assertEqual(pending(**options), (sent,))
            acknowledge(sent, **options)
            self.assertFalse(has_pending(**options))

    def test_reason_is_limited_to_safe_codes(self) -> None:
        outcome = failure("2.26.18", "b" * 40, "2.26.17", "a" * 40, "failed", "secret report", "unknown")
        self.assertTrue(outcome.valid())
        self.assertEqual(outcome.reason, "unknown")
        self.assertEqual(outcome.rollback, "not-needed")
        self.assertFalse(replace(outcome, result="installed", reason="verified").valid())
