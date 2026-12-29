"""Local registration ownership and transport, without network or host changes."""

from contextlib import nullcontext
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

from libs.JBLibs.managed_fs import ManagedPathSnapshot
from libs.app.php_manager import ispconfig_api as api, ispconfig_sync as sync
from libs.app.php_manager.ispconfig_form import RegistrationFields, RegistrationForm, PanelChoice
from libs.app.php_manager.managed_inventory import managed_php


class RegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.build = managed_php("8.4.29")
        self.base = RegistrationForm(
            "dev-vm", "78301cc1-fd78-43c5-b23b-c1c92b806489", None, PanelChoice(1, "dev-vm"),
            (PanelChoice(0, ""),), ("phpsys_php84",),
            RegistrationFields("sys_app PHP 8.4 FPM", "y", 1, 0, 100, None, None, "phpsys-php84-fpm",
                               "/opt/phpsys/php-8.4/etc", "/opt/phpsys/php-8.4/etc/php-fpm.d",
                               "/run/phpsys-php84", "/opt/phpsys/php-8.4/bin/php", "phpsys_php84"),
            "not_registered", None, (),
        )
        self.form = self.base
        self.row: dict[str, Any] | None = None
        self.files: dict[str, ManagedPathSnapshot] = {}
        self.actions: list[str] = []
        self.settings = api.ApiSettings("https://panel.test/remote/json.php", "local", "never-export")
        for key, value in {
            "read_managed_builds": lambda: (self.build,), "current_usage": lambda _: None,
            "registration_form": lambda _: self.form, "extension_installed": lambda: True,
            "managed_slot_lock": lambda _: nullcontext(), "_settings": lambda: self.settings,
            "_remote": self.remote, "snapshot_managed_path": self.snapshot,
            "ensure_managed_file": self.save, "restore_managed_path": self.remove,
        }.items():
            mock = patch.object(sync, key, value)
            mock.start()
            self.addCleanup(mock.stop)

    def snapshot(self, path: Path, **kwargs: Any) -> ManagedPathSnapshot:
        if path == sync.STATE:
            return ManagedPathSnapshot(path, "directory", 0o750, 0, 44)
        return self.files.get(path.name, ManagedPathSnapshot(path, "missing"))

    def save(self, path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
        self.assertNotIn(b"never-export", data)
        self.files[path.name] = ManagedPathSnapshot(path, "file", mode, uid, gid, data)

    def remove(self, before: ManagedPathSnapshot) -> None:
        self.files.pop(before.path.name, None)

    def remote(self, settings: api.ApiSettings, method: str, **params: Any) -> Any:
        if method == "sysapps_php_list":
            return [self.row] if self.row is not None else []
        self.assertEqual(method, "sysapps_php_apply")
        request = self.files["request.json"]
        self.assertEqual((request.mode, request.uid, request.gid), (0o640, 0, 44))
        job = json.loads(request.data)
        self.assertEqual(params, {"nonce": job["nonce"]})
        self.assertEqual((job["host"], job["instance"], job["server"]), ("dev-vm", self.base.instance, 1))
        self.actions.append(job["action"])
        version = str(len(self.actions)) * 64
        if job["action"] == "delete":
            self.form = self.base
            self.row = None
        else:
            self.row = dict(job["fields"], server_php_id=22, revision=version)
            self.form = replace(self.base, record_id=22, state="registered", web_count=0,
                                fields=replace(self.base.fields, sortprio=job["fields"]["sortprio"]))
        return {"id": 22, "instance": job["instance"], "revision": version if self.row else None}

    def create(self) -> None:
        plan = sync.review_registration("8.4", self.base)
        self.assertEqual(plan.action, "add")
        self.assertNotIn("never-export", repr(plan))
        self.assertEqual(self.files, {})
        self.assertEqual(sync.apply_registration(plan), 22)
        self.assertTrue(sync.locally_owned(self.form, "8.4"))
        self.assertEqual(self.files["8.4.json"].mode, 0o600)
        self.assertNotIn("request.json", self.files)

    def test_create_update_delete_and_noop(self) -> None:
        self.create()
        self.assertFalse(sync.review_registration("8.4", self.form).changes)
        review = sync.review_registration("8.4", self.form.with_choices(0, 111, "phpsys_php84"))
        self.assertEqual(review.changes, (("sortprio", "100", "111"),))
        self.assertEqual(sync.apply_registration(review), 22)
        self.assertEqual(self.row["sortprio"], 111)
        sync.apply_registration(sync.review_registration("8.4", self.form, remove=True))
        self.assertEqual(self.actions, ["add", "update", "delete"])
        self.assertEqual(self.files, {})

    def test_only_exact_local_installation(self) -> None:
        for form in (replace(self.base, host="other"), replace(self.base, instance="other"),
                     replace(self.base, fields=replace(self.base.fields, php_cli_binary="/usr/bin/php8.4")),
                     replace(self.base, fields=replace(self.base.fields, php_jk_section="php8_4"))):
            with self.assertRaises(api.ISPConfigApiError):
                sync.review_registration("8.4", form)
        self.assertFalse(self.actions)

    def test_foreign_manual_record_never_adopted(self) -> None:
        self.create()
        self.files.clear()
        for remove in (True, False):
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_foreign"):
                sync.review_registration("8.4", self.form, remove=remove)
        self.assertFalse(sync.locally_owned(self.form, "8.4"))

    def test_drift_between_plan_and_apply_is_rejected(self) -> None:
        self.create()
        plan = sync.review_registration("8.4", self.form, remove=True)
        self.row["revision"] = "b" * 64
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
            sync.apply_registration(plan)
        self.assertEqual(self.actions, ["add"])

    def test_wrong_id_and_duplicate_endpoint(self) -> None:
        self.create()
        self.row["server_php_id"] = 42
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
            sync.review_registration("8.4", self.form)
        with patch.object(sync, "_remote", return_value=[self.row, self.row]):
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
                sync.review_registration("8.4", self.form)

    def test_web_usage_and_unknown_count_protect_records(self) -> None:
        self.create()
        for count in (1, None):
            self.form = replace(self.form, web_count=count)
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_in_use"):
                sync.review_registration("8.4", self.form, remove=True)

    def test_uncertain_reply_never_retries_or_adopts(self) -> None:
        plan = sync.review_registration("8.4", self.form)
        def lost(*args: Any, **kwargs: Any) -> Any:
            result = self.remote(*args, **kwargs)
            if args[1] == "sysapps_php_apply":
                raise api.ISPConfigApiError("api_unavailable_or_untrusted")
            return result
        with patch.object(sync, "_remote", side_effect=lost):
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_readback"):
                sync.apply_registration(plan)
        self.assertEqual(self.actions, ["add"])
        self.assertFalse(self.files)
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_foreign"):
            sync.review_registration("8.4", self.form, remove=True)

    def test_server_readback_mismatch_is_not_success(self) -> None:
        plan = sync.review_registration("8.4", self.form)
        def stale(*args: Any, **kwargs: Any) -> Any:
            result = self.remote(*args, **kwargs)
            if args[1] == "sysapps_php_list" and self.actions:
                return []
            return result
        with patch.object(sync, "_remote", side_effect=stale):
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_readback"):
                sync.apply_registration(plan)
        self.assertNotIn("request.json", self.files)
        self.assertEqual(self.actions, ["add"])

    def test_new_account_needs_no_general_server_get(self) -> None:
        with patch.object(api, "_settings", return_value=self.settings), patch.object(api, "extension_installed", return_value=True), \
                patch.object(api, "_call", side_effect=["session", [{"server_id": 1}], True]) as call:
            self.assertEqual(api.test_api_connection(1), 1)
        self.assertEqual([c.args[2] for c in call.call_args_list], ["login", "sysapps_php_list", "logout"])

    def test_unavailable_module_never_writes(self) -> None:
        with patch.object(sync, "extension_installed", return_value=False):
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_extension_missing"):
                sync.review_registration("8.4", self.form)
        self.assertFalse(self.actions)

    def test_cancel_and_wrong_record_confirmation(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as ui
        instance = ui._ISPConfigMenu()
        instance.form = self.form
        instance.usage = SimpleNamespace(installation=SimpleNamespace(series="8.4"))
        with patch.object(ui, "printBlock"), patch.object(ui, "confirm", return_value=False):
            instance._sync(SimpleNamespace(choice="a"))
        self.assertFalse(self.actions)
        self.create()
        instance.form = self.form
        with patch.object(ui, "printBlock"), patch.object(ui, "get_input", return_value="23"), \
                patch.object(ui, "confirm") as confirm:
            instance._sync(SimpleNamespace(choice="r"))
            confirm.assert_not_called()
        self.assertEqual(self.actions, ["add"])
