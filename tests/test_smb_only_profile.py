from __future__ import annotations

import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app import user_access_profiles as store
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
