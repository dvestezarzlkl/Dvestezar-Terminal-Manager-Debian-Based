from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app import break_glass_headless as headless


class BreakGlassHeadlessTests(unittest.TestCase):
    def test_requires_root(self):
        with patch.object(headless.os, "geteuid", return_value=1000):
            self.assertEqual(headless.main(), 77)

    def test_missing_machine_id_fails_closed(self):
        from libs.app import cfg
        with (
            patch.object(headless.os, "geteuid", return_value=0),
            patch.object(cfg, "load"),
            patch.object(cfg, "machineInfo", SimpleNamespace(machine_id="")),
            patch("libs.JBLibs.helper.setLng"),
        ):
            self.assertEqual(headless.main(), 1)

    def test_busy_lifecycle_is_retryable_success(self):
        from libs.app import cfg
        from libs.app import break_glass_lock as lock
        with (
            patch.object(headless.os, "geteuid", return_value=0),
            patch.object(cfg, "load"),
            patch.object(
                cfg,
                "machineInfo",
                SimpleNamespace(machine_id="machine-1"),
            ),
            patch("libs.JBLibs.helper.setLng"),
            patch(
                "libs.app.break_glass_lock.break_glass_lock",
                side_effect=lock.BreakGlassBusy("busy"),
            ),
        ):
            self.assertEqual(headless.main(), 0)

    def test_reconcile_failure_returns_nonzero(self):
        from libs.app import cfg
        with (
            patch.object(headless.os, "geteuid", return_value=0),
            patch.object(cfg, "load"),
            patch.object(
                cfg,
                "machineInfo",
                SimpleNamespace(machine_id="machine-1"),
            ),
            patch("libs.JBLibs.helper.setLng"),
            patch(
                "libs.app.break_glass_lock.break_glass_lock",
                return_value=nullcontext(),
            ),
            patch(
                "libs.app.break_glass_store.reconcile_expired",
                return_value=SimpleNamespace(
                    revoked=0,
                    rejected_expired=0,
                    failed=1,
                ),
            ),
        ):
            self.assertEqual(headless.main(), 2)


if __name__ == "__main__":
    unittest.main()
