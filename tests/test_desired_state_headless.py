from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from libs.JBLibs.desired_state import Change, HandlerRegistry

from libs.app import desired_state_headless as cli


class _Handler:
    capability = "demo"

    def plan(self, operation, *, context, resources):
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                changed=False,
                reason="already desired",
            ),
        )


class DesiredStateHeadlessTests(unittest.TestCase):
    def _path(self, tmp: str) -> Path:
        path = Path(tmp) / "desired.json"
        path.write_text(
            json.dumps(
                {
                    "format": "jb-desired-state",
                    "version": 1,
                    "targets": [
                        {
                            "selectors": [
                                {"kind": "device", "value": "host-a"},
                            ],
                            "operations": [
                                {
                                    "id": "demo.ensure",
                                    "capability": "demo",
                                    "action": "ensure",
                                    "subject": "example",
                                    "params": {"value": "hidden"},
                                }
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return path

    def test_validate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._path(tmp)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["validate", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("VALID format=jb-desired-state version=1", out.getvalue())

    def test_inspect_hides_params(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._path(tmp)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(
                    ["inspect", str(path), "--device-id", "host-a", "--json"]
                )
        self.assertEqual(code, 0)
        self.assertIn("demo.ensure", out.getvalue())
        self.assertNotIn("hidden", out.getvalue())

    def test_plan_uses_supplied_registry(self):
        registry = HandlerRegistry()
        registry.register(_Handler())
        with tempfile.TemporaryDirectory() as tmp:
            path = self._path(tmp)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(
                    ["plan", str(path), "--device-id", "host-a"],
                    registry=registry,
                )
        self.assertEqual(code, 0)
        self.assertIn("changes: 0", out.getvalue())

    def test_plan_fails_closed_without_handler(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._path(tmp)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = cli.main(
                    ["plan", str(path), "--device-id", "host-a"]
                )
        self.assertEqual(code, 1)
        self.assertIn("No desired-state handler registered", err.getvalue())


if __name__ == "__main__":
    unittest.main()
