from __future__ import annotations

import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app import user_access_profiles as store
from libs.app.menus.app_30_ssh import menu as overview
from libs.app.menus.app_30_ssh import user_smb_profile as core
from libs.app.menus.app_30_ssh.menu_user_base import menu_user_base
from libs.app.menus.app_30_ssh.menu_user_edit import menu_user_edit
from libs.app.menus.app_30_ssh.menu_user_smb_only import menu_user_smb_only
from libs.app.menus.app_30_ssh.menu_user_groups import menu_user_groups
from libs.app.managed_user_profile_control import (
    ManagedProfileControl, FIELD_GROUPS, FIELD_SHELL, FIELD_SSH_ACCESS,
    FIELD_PASSWORD_STATE, FIELD_PRIVILEGE,
)


class SmbOnlyProfileTests(unittest.TestCase):
    def test_user_table_preserves_numeric_choices_and_profile_routes(self):
        users = [
            SimpleNamespace(userName="root", hasSudo=True, keyCount=1),
            SimpleNamespace(userName="alice", hasSudo=False, keyCount=0),
            SimpleNamespace(userName="bob", hasSudo=False, keyCount=2),
        ]
        marked = {"alice": store.LocalAccessProfile("alice", 1001, "active")}
        for unavailable in (False, True):
            with self.subTest(unavailable=unavailable):
                screen = overview.menu()
                error = store.LocalProfileError("profile store unavailable") if unavailable else None
                with (
                    patch.object(screen, "_setAppHeader"),
                    patch.object(overview, "getSshManager", return_value=users),
                    patch.object(overview, "network_lists_menu_item", return_value=overview.c_menu_item("Networks")),
                    patch.object(overview, "load_profiles", return_value=marked, side_effect=error),
                    patch.object(overview.samba, "list_account_uids", return_value=(
                        SimpleNamespace(state=overview.samba.AVAILABLE), {"alice": 1001},
                    )),
                    patch.object(overview, "group_summary_or_none", return_value=SimpleNamespace(
                        uid=1001, primary_name="users", supplementary=(),
                    )),
                    patch.object(core, "health", return_value=()),
                    patch.object(overview, "authorized_key_count", return_value=3),
                ):
                    screen.onShowMenu()

                rows = [item for item in screen.menu if item is not None and item.choice and item.choice.isdecimal()]
                self.assertEqual([item.choice for item in rows], ["0", "1", "2"])
                for item, user in zip(rows, users, strict=True):
                    self.assertIs(item.data.selectedUser, user)
                self.assertIsInstance(rows[0].onSelect, menu_user_edit)
                self.assertIsInstance(rows[1].onSelect, menu_user_smb_only)
                self.assertIsInstance(rows[2].onSelect, menu_user_smb_only if unavailable else menu_user_edit)
                self.assertIn("PROFILE ?" if unavailable else "SMB ONLY", rows[1].label)
                self.assertEqual(rows[1].label.split("|")[-1].strip(), "3")

    def test_root_managed_intent_roundtrip_and_stale_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profiles.json"
            args = dict(path=path, machine_id="a" * 32, owner_uid=os.getuid())
            pending = store.LocalAccessProfile("alice", 1001, "pending")
            self.assertEqual(store.load_profiles(**args), {})
            store.save_profile("alice", pending, expected=None, **args)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(store.load_profiles(**args), {"alice": pending})
            with self.assertRaises(store.LocalProfileError):
                store.save_profile("alice", None, expected=None, **args)
            with self.assertRaises(store.LocalProfileError):
                store.load_profiles(path=path, machine_id="b" * 32, owner_uid=os.getuid())
            path.chmod(0o644)
            with self.assertRaises(store.LocalProfileError):
                store.load_profiles(**args)

    def test_marker_blocks_terminal_fields_but_not_acl_groups(self):
        with patch.object(store, "profile_record", return_value=store.LocalAccessProfile("alice", 1001, "active")):
            control = ManagedProfileControl("alice")
            self.assertFalse(control.authoritative)
            self.assertFalse(control.field_locked(FIELD_GROUPS))
            for field in (FIELD_SHELL, FIELD_SSH_ACCESS, FIELD_PASSWORD_STATE, FIELD_PRIVILEGE):
                self.assertTrue(control.field_locked(field))

    def test_sibling_menus_share_group_editor_and_not_terminal_implementation(self):
        self.assertTrue(issubclass(menu_user_edit, menu_user_base))
        self.assertTrue(issubclass(menu_user_smb_only, menu_user_base))
        self.assertIs(menu_user_edit._group_item, menu_user_smb_only._group_item)
        self.assertIs(menu_user_edit.deleteUser, menu_user_smb_only.deleteUser)
        self.assertFalse(issubclass(menu_user_smb_only, menu_user_edit))
        screen = menu_user_smb_only()
        screen._mData = SimpleNamespace(selectedUser=SimpleNamespace(userName="alice"))
        with patch("libs.app.menus.app_30_ssh.menu_user_smb_only.terminal_restricted", return_value=True), patch(
            "libs.app.menus.app_30_ssh.menu_user_smb_only.profile_record",
            return_value=store.LocalAccessProfile("alice", 1001, "active"),
        ), patch("libs.app.menus.app_30_ssh.menu_user_smb_only.health", return_value=()), patch(
            "libs.app.menus.app_30_ssh.menu_user_smb_only.pwd.getpwnam",
            return_value=SimpleNamespace(pw_dir="/home/alice", pw_shell="/usr/sbin/nologin"),
        ), patch("libs.app.menus.app_30_ssh.menu_user_smb_only.password_state", return_value=SimpleNamespace(locked=True)), patch(
            "libs.app.menus.app_30_ssh.menu_user_smb_only.group_summary_or_none", return_value=None,
        ), patch("libs.app.menus.app_30_ssh.menu_user_base.user_contact.get_user_email", return_value=None), patch(
            "libs.app.menus.app_30_ssh.menu_user_base.samba_status_label", return_value="PRESENT",
        ), patch.object(screen, "_setAppHeader"):
            screen.onShowMenu()
        actions = {i.choice: i for i in screen.menu if i.choice}
        self.assertEqual(set(actions), {"groups", "smb", "profile", "mail", "d"})
        self.assertIsInstance(actions["groups"].onSelect, menu_user_groups)

    def test_profile_table_classifies_passdb_without_relabeling_unknown(self):
        backend = SimpleNamespace(state=core.samba.AVAILABLE)
        active = store.LocalAccessProfile("alice", 1001, "active")
        self.assertEqual(core.profile_table_label("alice", 1001, {}, backend, {}), "UNIX")
        self.assertEqual(core.profile_table_label("alice", 1001, {}, backend, {"alice": 1001}), "UNIX+SMB")
        with patch.object(core, "health", return_value=()):
            self.assertEqual(core.profile_table_label("alice", 1001, {"alice": active}, backend, {"alice": 1001}), "SMB ONLY")
        self.assertEqual(core.profile_table_label("alice", 1002, {"alice": active}, backend, {"alice": 1002}), "SMB ONLY !")

    def test_restriction_intent_precedes_system_mutations(self):
        entry = SimpleNamespace(pw_uid=1001, pw_shell="/bin/bash")
        events = []
        def save(name, value, **kw):
            events.append(value.state)
        with patch.object(core, "_ordinary", return_value=entry), patch.object(
            core, "_entry", return_value=entry,
        ), patch.object(core, "_require_idle"), patch.object(
            core, "profile_record", return_value=None,
        ), patch.object(core.samba, "inspect_account", return_value=core.samba.AccountStatus(core.samba.PRESENT, 1001, "tdbsam")), patch.object(
            core, "save_profile", side_effect=save,
        ), patch.object(core, "nologin_shell", return_value="/usr/sbin/nologin"), patch.object(
            core.sshMng, "setUserShell", side_effect=lambda *a: events.append("shell"),
        ), patch.object(core, "password_state", return_value=SimpleNamespace(locked=False)), patch.object(
            core.sshMng, "lockSystemUserPwd", side_effect=lambda *a: events.append("lock"),
        ), patch.object(core, "_set_ssh_deny", side_effect=lambda *a: events.append("deny")), patch.object(
            core, "health", return_value=(),
        ):
            self.assertEqual(core.enable_smb_only("alice").state, "active")
        self.assertEqual(events, ["pending", "shell", "lock", "deny", "active"])


@unittest.skipUnless(os.environ.get("SMB_SSHD_CONTAINER"), "requires isolated OpenSSH parser")
class RealSmbOnlyPolicyTests(unittest.TestCase):
    def test_denial_applies_only_to_selected_user_and_releases_cleanly(self):
        import subprocess
        container = os.environ["SMB_SSHD_CONTAINER"]
        modern = os.environ["SMB_SSHD_BACKEND"] == "dropin"

        def runner(args, *, check=False, timeout=20):
            return subprocess.run(
                ["docker", "exec", container, "/usr/sbin/sshd", *args[1:]],
                text=True, capture_output=True, check=check, timeout=timeout,
            )

        with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
            root = Path(tmp)
            paths = core.sshd.SshdConfigPaths(main=root / "sshd_config", dropin_dir=root / "sshd_config.d")
            paths.dropin_dir.mkdir()
            original = (
                (f"Include {paths.dropin_dir}/*.conf\n" if modern else "")
                + "Port 2222\nUsePAM yes\nPasswordAuthentication yes\n"
                + "PubkeyAuthentication yes\nDenyUsers nobody\nDenyUsers daemon\n"
                + "Subsystem sftp internal-sftp\n"
            )
            paths.main.write_text(original, encoding="utf-8")
            self.assertEqual(core.sshd.detect_sshd_config_backend(paths=paths, runner=runner),
                             os.environ["SMB_SSHD_BACKEND"])
            before = core._deny_users("root", "127.0.0.1", paths=paths, runner=runner)
            reloads = []
            def reload_fn(**kwargs):
                reloads.append(True)
            core._set_ssh_deny("www-data", True, paths=paths, runner=runner, reload_fn=reload_fn)
            self.assertTrue(core.ssh_denied("www-data", paths=paths, runner=runner))
            for addr in ("127.0.0.1", "::1"):
                self.assertIn("www-data", core._deny_users("www-data", addr, paths=paths, runner=runner))
                self.assertEqual(core._deny_users("root", addr, paths=paths, runner=runner), before)
            core._set_ssh_deny("www-data", False, paths=paths, runner=runner, reload_fn=reload_fn)
            self.assertFalse(core.ssh_denied("www-data", paths=paths, runner=runner))
            self.assertEqual(core._deny_users("root", "127.0.0.1", paths=paths, runner=runner), before)
            self.assertEqual(paths.main.read_text(encoding="utf-8").strip(), original.strip())
            self.assertEqual(len(reloads), 2)


class SharedAclEditorTests(unittest.TestCase):
    def test_smb_only_group_add_rolls_back_unexpected_effective_sudo(self):
        from libs.app.menus.app_30_ssh import menu_user_groups as groups
        screen = groups.menu_user_groups()
        screen._mData = SimpleNamespace(selectedUser=SimpleNamespace(userName="alice"))
        before = groups.UserGroupSummary("alice", 1001, "/home/alice", "alice", 1001, ())
        with patch.object(groups, "read_group_summary", return_value=before), patch.object(
            groups, "_group_block_reason", return_value="",
        ), patch.object(groups, "_group_choices", return_value=(("share", 2000),)), patch.object(
            groups, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=("share", 2000))),
        ), patch.object(groups, "confirm", return_value=True), patch.object(
            groups.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=2000),
        ), patch.object(groups.grp, "getgrall", return_value=[]), patch.object(
            groups, "_protected_group_ids", return_value={0},
        ), patch.object(groups, "terminal_restricted", return_value=True), patch.object(
            groups, "effective_sudo", side_effect=[False, True, False],
        ), patch.object(groups, "ensure_user_group") as add, patch.object(
            groups, "remove_user_group",
        ) as remove:
            result = screen.add_group(None)
        add.assert_called_once_with("alice", "share")
        remove.assert_called_once_with("alice", "share")
        self.assertEqual(result.err, groups.TXT_SMB_PROFILE_GROUP_REJECTED)

    def test_profile_transition_dispatches_the_correct_sibling(self):
        from libs.app.menus.app_30_ssh import menu_user_base as ui
        screen = menu_user_edit()
        item = SimpleNamespace(data=SimpleNamespace(selectedUser=SimpleNamespace(userName="alice")))
        classes = []
        def run(instance, item):
            classes.append(type(instance))
            instance._profile_changed = len(classes) == 1
            return None
        with patch.object(ui, "terminal_restricted", side_effect=[False, True]), patch.object(
            ui.ssh_menu, "run", autospec=True, side_effect=run,
        ):
            self.assertIsNone(screen.run(item))
        self.assertEqual(classes, [menu_user_edit, menu_user_smb_only])
