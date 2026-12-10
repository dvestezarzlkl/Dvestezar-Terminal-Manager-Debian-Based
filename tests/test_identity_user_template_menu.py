from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.app.menus.app_30_ssh import menu_user_template_preview as menu


class IdentityUserTemplateMenuTests(unittest.TestCase):
    def _screen(self, username="alice"):
        screen = menu.menu_user_template_preview()
        selected = SimpleNamespace(
            userName=username,
            refresh=lambda: None,
        )
        screen._mData = SimpleNamespace(selectedUser=selected)
        return screen

    def _raw(self, username="alice"):
        return {
            "format": "jb-desired-state",
            "version": 1,
            "metadata": {
                "kind": "identity.user-template",
                "template_version": 1,
                "name": username,
                "portable": True,
            },
            "targets": [
                {
                    "selectors": [
                        {
                            "kind": "device",
                            "value": f"__template__:identity.user:{username}",
                        }
                    ],
                    "operations": [
                        {
                            "id": f"identity.user:{username}",
                            "capability": "identity.user",
                            "action": "ensure",
                            "subject": username,
                            "params": {},
                        }
                    ],
                }
            ],
        }

    def test_import_refuses_template_for_other_user(self):
        screen = self._screen("alice")
        with tempfile.TemporaryDirectory() as tmp:
            selected = Path(tmp) / "bob.json"
            target = Path(tmp) / "alice.json"
            with (
                patch.object(menu, "selectFile", return_value=selected),
                patch.object(menu, "load_user_template", return_value=self._raw("bob")),
                patch.object(menu, "template_username", return_value="bob"),
                patch.object(screen, "_stored_path", return_value=target),
                patch.object(menu, "save_user_template_document") as save,
            ):
                result = screen.importFile(
                    SimpleNamespace()
                )
        self.assertIn("bob", result)
        self.assertIn("alice", result)
        save.assert_not_called()

    def test_import_saves_validated_template_to_local_slot(self):
        screen = self._screen("alice")
        raw = self._raw("alice")
        with tempfile.TemporaryDirectory() as tmp:
            selected = Path(tmp) / "incoming.json"
            target = Path(tmp) / "alice.json"
            with (
                patch.object(menu, "selectFile", return_value=selected),
                patch.object(menu, "load_user_template", return_value=raw),
                patch.object(menu, "template_username", return_value="alice"),
                patch.object(screen, "_stored_path", return_value=target),
                patch.object(
                    menu,
                    "save_user_template_document",
                    return_value=target,
                ) as save,
            ):
                result = screen.importFile(SimpleNamespace())
        save.assert_called_once_with(raw, path=target)
        self.assertIn(str(target), result)

    def test_plan_binds_stored_template_to_machine_id_and_ack_callback(self):
        screen = self._screen("alice")
        raw = self._raw("alice")
        bound = {"bound": True}
        loaded = object()
        registry = object()
        report = object()
        with (
            patch.object(screen, "_stored", return_value=(raw, "")),
            patch.object(
                screen,
                "_stored_path",
                return_value=Path("/etc/jb_sys_apps/identity_templates/alice.json"),
            ),
            patch.object(screen, "_machine_id", return_value="machine-123"),
            patch.object(menu, "template_username", return_value="alice"),
            patch.object(menu, "bind_template_document", return_value=bound) as bind,
            patch.object(
                menu,
                "loaded_document_from_mapping",
                return_value=loaded,
            ) as load,
            patch.object(menu, "build_registry", return_value=registry) as build_registry,
            patch.object(menu, "build_plan_report", return_value=report) as build_plan,
            patch.object(menu, "wait_user_access_ack", return_value=True) as wait_ack,
        ):
            actual_report, actual_registry = screen._plan_stored()
            callback = build_registry.call_args.kwargs["identity_acknowledge"]
            self.assertTrue(callback("token", 123.0))

        self.assertIs(actual_report, report)
        self.assertIs(actual_registry, registry)
        bind.assert_called_once_with(raw, "machine-123")
        load.assert_called_once()
        build_plan.assert_called_once_with(
            loaded,
            registry=registry,
            device_id="machine-123",
        )
        wait_ack.assert_called_once_with("alice", "token", 123.0)

    def test_apply_uses_guarded_policy_and_never_enables_destructive(self):
        screen = self._screen("alice")
        report = SimpleNamespace(
            plan=SimpleNamespace(has_changes=True),
            changed_count=2,
        )
        registry = object()
        result = SimpleNamespace(run_id="run-123")
        with (
            patch.object(screen, "_plan_stored", return_value=(report, registry)),
            patch.object(menu, "render_plan_text", return_value="PLAN"),
            patch.object(menu, "cls"),
            patch.object(menu, "confirm", return_value=True),
            patch.object(menu, "runtime_operation", return_value=nullcontext()),
            patch.object(menu, "apply_plan", return_value=result) as apply,
        ):
            message = screen.applyStored(SimpleNamespace())

        kwargs = apply.call_args.kwargs
        self.assertIs(kwargs["registry"], registry)
        self.assertTrue(kwargs["policy"].allow_guarded)
        self.assertFalse(kwargs["policy"].allow_destructive)
        self.assertIn("run-123", message)

    def test_apply_no_change_does_not_mutate(self):
        screen = self._screen("alice")
        report = SimpleNamespace(
            plan=SimpleNamespace(has_changes=False),
            changed_count=0,
        )
        with (
            patch.object(screen, "_plan_stored", return_value=(report, object())),
            patch.object(menu, "apply_plan") as apply,
        ):
            message = screen.applyStored(SimpleNamespace())
        apply.assert_not_called()
        self.assertEqual(message, menu.TXT_IDENTITY_TEMPLATE_NO_CHANGE)


if __name__ == "__main__":
    unittest.main()
