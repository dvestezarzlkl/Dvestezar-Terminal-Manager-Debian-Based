"""Manual update reports phases on the TTY. Headless output remains private."""
from __future__ import annotations

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import pty
import select
import shlex
import sys
import tempfile
import unittest

from libs.app import scheduler_tick, update_progress
from libs.app.post_update_sync import Request


class UpdateProgressTests(unittest.TestCase):
    def test_verification_and_deferred_report_do_not_claim_success(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertTrue(update_progress.verify(lambda: True))
            self.assertEqual(update_progress.synchronize(lambda: 75), 75)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn("Hub", lines[-2])
        self.assertIn("Hub", lines[-1])
        self.assertNotEqual(lines[0], lines[1])

    def test_real_child_emits_czech_steps_only_to_interactive_terminal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "probe.py"
            script.write_text("""
import sys
from unittest.mock import patch
from types import SimpleNamespace
from libs.app import cfg
from libs.app.hub import headless, provider_discovery, runtime
from libs.app import scheduler_state

def collect(progress=None):
    if progress is not None:
        progress(1,3,'core inventory')
        progress(2,3,'php inventory')
        progress(2,3,'bad\\nprivate')
        progress(3,3,'finalization')
    print("private")
    print("private", file=sys.stderr)
    return SimpleNamespace(error=None, success=True, provider_counts={}, warnings=[])

cfg.LANGUAGE = "cs-CZ"
cfg.HUB_ENABLED = True
cfg.HUB_SYNC_MODE = "timer"
with (patch.object(cfg, 'load'), patch.object(scheduler_state, 'load_pending', return_value=object()),
      patch.object(headless, '_ack_post_update_sync'),
      patch.object(provider_discovery, 'register_collectors', return_value=[]),
      patch.object(runtime.hub_runtime, 'sync_all', collect)):
    sys.exit(headless._main_locked())
""", encoding="utf-8")
            runner = root / "run.sh"
            package = shlex.quote(str(Path(__file__).resolve().parents[1]))
            runner.write_text(f"#!/bin/sh\nexport PYTHONPATH={package}\nexec {shlex.quote(sys.executable)} -B probe.py\n")
            runner.chmod(0o700)
            request = Request("a" * 40, "b" * 32, 8000)
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            with os.fdopen(slave, "w") as terminal, redirect_stdout(terminal):
                self.assertEqual(scheduler_tick.sync_post_update_hub(root, request), 0)
                self.assertFalse(select.select([master], [], [], 0)[0])
                self.assertEqual(scheduler_tick.sync_post_update_hub(root, request, interactive=True), 0)
                data = bytearray()
                while select.select([master], [], [], 0.1)[0]:
                    data.extend(os.read(master, 8192))
            text = data.decode()
            self.assertNotIn("private", text)
            self.assertLess(text.index("Hub 1/3"), text.index("Hub 2/3"))
            self.assertLess(text.index("desítky sekund"), text.index("Hub 3/3"))
