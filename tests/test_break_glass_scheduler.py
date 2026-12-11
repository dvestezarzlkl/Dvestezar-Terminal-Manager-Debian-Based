from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from libs.app import break_glass_scheduler as scheduler


class BreakGlassSchedulerTests(unittest.TestCase):
    def _layout(self, tmp: str):
        root = Path(tmp) / "sys_apps"
        units = Path(tmp) / "units"
        root.mkdir()
        units.mkdir()
        runner = root / "run.sh"
        runner.write_text("#!/bin/sh\n", encoding="utf-8")
        runner.chmod(0o755)
        return root, units

    def test_timer_is_persistent_local_and_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, units = self._layout(tmp)
            commands = []
            with (
                patch.object(scheduler.os, "geteuid", return_value=0),
                patch.object(
                    scheduler,
                    "_systemctl",
                    side_effect=lambda *args: commands.append(args),
                ),
            ):
                scheduler.ensure_expiry_timer(root=root, unit_dir=units)
                before = (
                    units / scheduler.TIMER_NAME
                ).read_bytes()
                scheduler.ensure_expiry_timer(root=root, unit_dir=units)

            service = (
                units / scheduler.SERVICE_NAME
            ).read_text(encoding="utf-8")
            timer = (
                units / scheduler.TIMER_NAME
            ).read_text(encoding="utf-8")
            self.assertIn("--break-glass-expire", service)
            self.assertNotIn("network-online.target", service)
            self.assertIn("OnBootSec=15s", timer)
            self.assertIn("OnUnitInactiveSec=30s", timer)
            self.assertEqual(
                (units / scheduler.TIMER_NAME).read_bytes(),
                before,
            )
            self.assertEqual(
                commands.count(
                    ("enable", "--now", scheduler.TIMER_NAME)
                ),
                2,
            )
            self.assertEqual(
                commands.count(("daemon-reload",)),
                1,
            )

    def test_unmanaged_unit_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, units = self._layout(tmp)
            (units / scheduler.TIMER_NAME).write_text(
                "[Timer]\nOnCalendar=daily\n",
                encoding="utf-8",
            )
            with (
                patch.object(scheduler.os, "geteuid", return_value=0),
                patch.object(scheduler, "_systemctl") as systemctl,
            ):
                with self.assertRaisesRegex(RuntimeError, "unmanaged"):
                    scheduler.ensure_expiry_timer(
                        root=root,
                        unit_dir=units,
                    )
            systemctl.assert_not_called()

    def test_enable_failure_rolls_back_new_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, units = self._layout(tmp)

            def fail_enable(*args):
                if args[:2] == ("enable", "--now"):
                    raise RuntimeError("simulated enable failure")

            with (
                patch.object(scheduler.os, "geteuid", return_value=0),
                patch.object(
                    scheduler,
                    "_systemctl",
                    side_effect=fail_enable,
                ),
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "simulated enable failure",
                ):
                    scheduler.ensure_expiry_timer(
                        root=root,
                        unit_dir=units,
                    )
            self.assertFalse(
                (units / scheduler.SERVICE_NAME).exists()
            )
            self.assertFalse(
                (units / scheduler.TIMER_NAME).exists()
            )


if __name__ == "__main__":
    unittest.main()
