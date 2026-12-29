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
from libs.app.php_manager.ispconfig_inventory import ISPConfigInventory, Website
from libs.app.php_manager.ispconfig_registration import Registration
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

    def test_normal_actions_never_adopt_a_manual_record(self) -> None:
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

    def manual(self, *, assigned: bool = True) -> ISPConfigInventory:
        """A matching manual panel entry with no ownership file."""
        self.form = replace(self.base, record_id=22, state="registered", web_count=int(assigned))
        fields = sync._fields(self.form)
        self.row = dict(fields, server_php_id=22, revision="a" * 64)
        paths = {k: str(v) for k, v in fields.items() if k.startswith("php_") and k != "php_jk_section"}
        record = Registration(22, True, paths, 1, int(assigned), name=self.form.fields.name,
                              client_id=0, sort_priority=100, jailkit_section="phpsys_php84")
        sites = (Website(3, "web.test", "vhost", True, "php-fpm", 22),) if assigned else ()
        panel = ISPConfigInventory(1, (record,), sites, None)
        inventory = patch.object(sync, "read_ispconfig_inventory", return_value=panel)
        inventory.start()
        self.addCleanup(inventory.stop)
        return panel

    def test_explicit_adoption_only_records_local_ownership_with_live_web(self) -> None:
        panel = self.manual()
        before = dict(self.row)
        plan = sync.review_registration("8.4", self.form, adopt=True)
        self.assertEqual((plan.action, plan.websites, plan.changes), ("adopt", panel.websites, ()))
        self.assertNotIn("never-export", repr(plan))
        self.assertFalse(self.files)
        with patch.object(sync, "_submit", side_effect=AssertionError("unexpected submission")):
            self.assertEqual(sync.apply_registration(plan), 22)
        self.assertEqual(self.row, before)
        self.assertEqual(list(self.files), ["8.4.json"])
        receipt = self.files["8.4.json"]
        self.assertEqual((receipt.uid, receipt.gid, receipt.mode), (0, 0, 0o600))
        self.assertEqual(json.loads(receipt.data), {"host": "dev-vm", "instance": self.form.instance,
                         "server": 1, "id": 22, "revision": "a" * 64})
        self.assertTrue(sync.locally_owned(self.form, "8.4"))
        for remove in (False, True):
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_in_use"):
                sync.review_registration("8.4", self.form, remove=remove)
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
            sync.apply_registration(plan)
        self.assertFalse(self.actions)

    def test_panel_null_cgi_is_empty_but_missing_fields_and_paths_are_not(self) -> None:
        panel = self.manual()
        record = panel.registrations[0]
        for key in ("php_fastcgi_binary", "php_fastcgi_ini_dir"):
            record.values[key] = "NULL"
            self.row[key] = None
        plan = sync.review_registration("8.4", self.form, adopt=True)
        for key in ("php_fastcgi_binary", "php_fastcgi_ini_dir"):
            for invalid in ("NULL", "/usr/bin/php-cgi", " "):
                self.row[key] = invalid
                with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
                    sync.apply_registration(plan)
            del self.row[key]
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
                sync.apply_registration(plan)
            self.row[key] = None
            record.values[key] = "/usr/bin/php-cgi"
            with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
                sync.apply_registration(plan)
            record.values[key] = "NULL"
        self.assertFalse(self.files)
        self.assertEqual(sync.apply_registration(plan), 22)
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_in_use"):
            sync.review_registration("8.4", self.form, remove=True)
        self.assertFalse(self.actions)

    def test_unused_adopted_registration_uses_existing_update_and_removal(self) -> None:
        self.manual(assigned=False)
        sync.apply_registration(sync.review_registration("8.4", self.form, adopt=True))
        updated = self.form.with_choices(0, 101, "phpsys_php84")
        self.assertEqual(sync.apply_registration(sync.review_registration("8.4", updated)), 22)
        self.assertEqual(sync.apply_registration(sync.review_registration("8.4", self.form, remove=True)), 22)
        self.assertEqual(self.actions, ["update", "delete"])
        self.assertFalse(self.files)

    def test_adoption_rejects_missing_ambiguous_mismatched_and_edited_records(self) -> None:
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
            sync.review_registration("8.4", self.base, adopt=True)
        panel = self.manual()
        for candidate in (self.form.with_choices(0, 105, "phpsys_php84"), replace(self.form, instance="other"),
                          replace(self.form, host="other"), replace(self.form, record_id=99)):
            with self.assertRaises(api.ISPConfigApiError):
                sync.review_registration("8.4", candidate, adopt=True)
        with self.assertRaises(api.ISPConfigApiError):
            sync.review_registration("8.4", self.form, adopt=True, remove=True)
        for rows in ([], [self.row, self.row], [dict(self.row, php_cli_binary="/usr/bin/php8.4")],
                     [dict(self.row, php_jk_section="php8_4")], [dict(self.row, server_id=2)],
                     [dict(self.row, revision="")], [dict(self.row, server_php_id=1)]):
            with patch.object(sync, "_remote", return_value=rows), self.assertRaises(api.ISPConfigApiError):
                sync.review_registration("8.4", self.form, adopt=True)
        for invalid in (None, replace(panel, server_id=2), replace(panel, websites=()),
                        replace(panel, registrations=(replace(panel.registrations[0], name="edited"),))):
            with patch.object(sync, "read_ispconfig_inventory", return_value=invalid), self.assertRaises(api.ISPConfigApiError):
                sync.review_registration("8.4", self.form, adopt=True)
        self.form = replace(self.form, web_count=None)
        with self.assertRaises(api.ISPConfigApiError):
            sync.review_registration("8.4", self.form, adopt=True)
        self.assertFalse(self.files or self.actions)

    def test_adoption_rechecks_revision_web_identity_and_existing_receipt(self) -> None:
        panel = self.manual()
        plan = sync.review_registration("8.4", self.form, adopt=True)
        changed = replace(panel, websites=(replace(panel.websites[0], id=7, domain="other.test"),))
        with patch.object(sync, "read_ispconfig_inventory", return_value=changed), self.assertRaises(api.ISPConfigApiError):
            sync.apply_registration(plan)
        with patch.object(sync, "_remote", return_value=[dict(self.row, revision="c"*64)]), self.assertRaises(api.ISPConfigApiError):
            sync.apply_registration(plan)
        self.assertFalse(self.files)
        self.save(sync.STATE / "8.4.json", b"existing", 0o600, 0, 0)
        with self.assertRaisesRegex(api.ISPConfigApiError, "api_conflict"):
            sync.apply_registration(plan)
        self.assertEqual(self.files["8.4.json"].data, b"existing")
        self.assertFalse(self.actions)

    def test_adoption_rolls_back_own_receipt_on_failed_verification(self) -> None:
        self.manual()
        plan = sync.review_registration("8.4", self.form, adopt=True)
        for response in ([], [dict(self.row, revision="b" * 64)], api.ISPConfigApiError("api_readback")):
            with patch.object(sync, "_remote", side_effect=[[self.row], response]), self.assertRaises(api.ISPConfigApiError):
                sync.apply_registration(plan)
            self.assertFalse(self.files or self.actions)

        def fail_after_write(*args: Any, **kwargs: Any) -> None:
            self.save(*args, **kwargs)
            raise OSError("write failed")
        with patch.object(sync, "ensure_managed_file", side_effect=fail_after_write), self.assertRaises(OSError):
            sync.apply_registration(plan)
        self.assertFalse(self.files or self.actions)

    def test_adoption_menu_requires_matching_id_and_confirmation(self) -> None:
        from libs.app.menus.app_45_php_manager import menu as ui
        self.manual()
        instance = ui._ISPConfigMenu()
        instance._original = instance.form = self.form
        usage = SimpleNamespace(installation=SimpleNamespace(series="8.4", managed=True))
        instance.usage = usage
        with patch.object(ui, "printBlock"), patch.object(ui, "extension_installed", return_value=True), \
                patch.object(ui, "get_input", side_effect=[None, "23", "22", "22"]), \
                patch.object(ui, "confirm", side_effect=[False, True]) as confirm, \
                patch.object(ui, "current_usage", return_value=usage), patch.object(ui, "registration_form", return_value=self.form):
            instance.onShowMenu()
            self.assertIn("s", [item.choice for item in instance.menu])
            for prompts in (0, 0, 1):
                instance._sync(SimpleNamespace(choice="s"))
                self.assertEqual(confirm.call_count, prompts)
                self.assertFalse(self.files)
            instance._sync(SimpleNamespace(choice="s"))
            self.assertTrue(sync.locally_owned(self.form, "8.4"))
            instance.onShowMenu()
            self.assertFalse({"a", "s", "r", "v", "n"} & {item.choice for item in instance.menu})
            self.assertFalse(self.actions)
