from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.app.managed_user_profile_control import (
    FIELD_GROUPS, MODE_TEMPLATE_SYNC, ManagedProfileControl,
)
from libs.app.menus.app_30_ssh import menu as ssh_main
from libs.app.menus.app_30_ssh import menu_user_groups as groups


def entry(name, gid):
    return SimpleNamespace(gr_name=name, gr_gid=gid)


class UserGroupsMenuTests(unittest.TestCase):
    def setUp(self):
        self.before = groups.UserGroupSummary(
            "alice", 1001, "/home/alice", "alice", 1001, ("dev",),
        )
        self.catalog = [
            entry("alice", 1001), entry("primary-alias", 1001),
            entry("dev", 2001), entry("team", 2002),
            entry("sudo", 27), entry("sudo-alias", 27),
            entry("dialout", 20), entry("root", 0),
            entry("jb-ssh-private", 2003),
        ]
        self.screen = groups.menu_user_groups()
        self.screen._mData = SimpleNamespace(
            selectedUser=SimpleNamespace(userName="alice"),
        )

    def lookup(self, name):
        for group in self.catalog:
            if group.gr_name == name:
                return group
        raise KeyError(name)

    def test_summary_separates_primary_gid_aliases_from_secondary_memberships(self):
        user = SimpleNamespace(
            pw_name="alice", pw_uid=1001, pw_gid=1001, pw_dir="/home/alice",
        )
        with patch.object(groups.pwd, "getpwnam", return_value=user), patch.object(
            groups.grp, "getgrgid", return_value=self.catalog[0],
        ), patch.object(
            groups.grp, "getgrnam", side_effect=self.lookup,
        ), patch.object(
            groups, "get_user_groups",
            return_value=("alice", "primary-alias", "dev"),
        ):
            actual = groups.read_group_summary("alice")
        self.assertEqual(actual, self.before)
        self.assertEqual(groups.group_summary_short(actual), "G:alice +1")
        self.assertEqual(groups.primary_group_label(actual), "alice (1001)")

    def test_main_ssh_list_has_aligned_selectable_table(self):
        screen = ssh_main.menu()
        users = [
            SimpleNamespace(userName="alice", hasSudo=False, keyCount=1),
            SimpleNamespace(
                userName="backup_server_very_long_account", hasSudo=True, keyCount=12,
            ),
            SimpleNamespace(userName="unknown", hasSudo=False, keyCount=0),
        ]
        other = replace(self.before, username=users[1].userName,
                        primary_name="another_very_long_primary_group",
                        supplementary=tuple("g" + str(i) for i in range(13)))
        with patch.object(
            ssh_main, "getSshManager", return_value=users,
        ), patch.object(
            ssh_main, "authorized_key_count", side_effect=[2, 123, 0],
        ), patch.object(
            ssh_main, "group_summary_or_none", side_effect=[self.before, other, None],
        ), patch.object(ssh_main, "load_profiles", return_value={}), patch.object(
            ssh_main.samba, "list_account_uids",
            return_value=(SimpleNamespace(state=ssh_main.samba.AVAILABLE), {}),
        ), patch.object(screen, "_setAppHeader"):
            screen.onShowMenu()
        rows = [item for item in screen.menu
                if getattr(item, "choice", "") in ("0", "1", "2")]
        self.assertEqual(len(rows), 3)
        expected = [
            ["alice", "alice", "1", "UNIX", "N", "1", "2"],
            [users[1].userName, other.primary_name, "13", "UNIX", "Y", "12", "123"],
            ["unknown", "?", "?", "UNIX ?", "N", "0", "0"],
        ]
        positions = [i for i, char in enumerate(rows[0].label) if char == "|"]
        for row, user, cells in zip(rows, users, expected):
            self.assertEqual([x.strip() for x in row.label.split("|")], cells)
            self.assertEqual([i for i, char in enumerate(row.label) if char == "|"], positions)
            self.assertIs(row.data.selectedUser, user)
            self.assertIsInstance(row.onSelect, ssh_main.menu_user_edit)
            self.assertFalse(row.atRight)
        header = next(item for item in screen.menu
                      if ssh_main.TXT_USER_TABLE_PRIMARY in getattr(item, "label", ""))
        self.assertFalse(header.choice)
        header_positions = [i for i, char in enumerate(header.label) if char == "|"]
        self.assertEqual(
            [i - header_positions[0] for i in header_positions],
            [i - positions[0] for i in positions],
        )
        self.assertEqual(groups.primary_group_name_label(None), "?")

    def test_main_ssh_list_without_accounts_preserves_actions(self):
        screen = ssh_main.menu()
        with patch.object(ssh_main, "getSshManager", return_value=[]), patch.object(
            screen, "_setAppHeader",
        ):
            screen.onShowMenu()
        choices = [getattr(item, "choice", "") for item in screen.menu]
        self.assertIn("sec", choices)
        self.assertIn("lists", choices)
        self.assertIn("make", choices)
        self.assertNotIn("0", choices)

    def test_protected_group_names_gids_and_primary_aliases_not_editable(self):
        with patch.object(groups.grp, "getgrall", return_value=self.catalog), patch.object(
            groups.grp, "getgrnam", side_effect=self.lookup,
        ):
            self.assertEqual(groups._group_choices(self.before, add=True), (("team", 2002),))
            self.assertEqual(groups._group_choices(self.before, add=False), (("dev", 2001),))

    def test_root_and_managed_and_sftp_accounts_are_read_only(self):
        self.assertEqual(
            groups._group_block_reason(replace(self.before, uid=0)),
            groups.TXT_GROUPS_ROOT_LOCK,
        )
        control = ManagedProfileControl("alice", mode=MODE_TEMPLATE_SYNC)
        self.assertTrue(control.field_locked(FIELD_GROUPS))
        with patch.object(groups, "managed_profile_control", return_value=control):
            self.assertEqual(groups._group_block_reason(self.before), groups.TXT_GROUPS_MANAGED_LOCK)
        with patch.object(
            groups, "managed_profile_control", return_value=ManagedProfileControl("alice"),
        ):
            self.assertEqual(
                groups._group_block_reason(replace(self.before, home=groups.BASE_DIR + "/alice")),
                groups.TXT_GROUPS_SFTP_LOCK,
            )

    def test_root_can_view_but_not_edit_group_memberships(self):
        with patch.object(
            groups, "group_summary_or_none", return_value=replace(self.before, uid=0),
        ), patch.object(self.screen, "_setAppHeader"):
            self.screen.onShowMenu()
        items = {item.choice: item for item in self.screen.menu if getattr(item, "choice", "")}
        self.assertFalse(items["a"].enabled)
        self.assertFalse(items["p"].enabled)
        self.assertTrue(items["g"].enabled)

    def test_memberships_only_one_view_and_empty_view_disabled(self):
        for summary in (
            replace(self.before, supplementary=()),
            replace(self.before, supplementary=("sudo",)),
        ):
            with self.subTest(summary=summary), patch.object(
                groups, "group_summary_or_none", return_value=summary,
            ), patch.object(groups, "_group_block_reason", return_value=""), patch.object(
                groups, "_primary_block_reason", return_value="",
            ), patch.object(self.screen, "_setAppHeader"):
                self.screen.onShowMenu()
            items = {item.choice: item for item in self.screen.menu
                     if getattr(item, "choice", "")}
            self.assertTrue(items["a"].enabled)
            self.assertTrue(items["p"].enabled)
            self.assertEqual(items["g"].enabled, bool(summary.supplementary))
            self.assertNotIn("d", items)
            self.assertFalse(any(item.label.strip() == "sudo" for item in items.values()))

    def test_membership_view_keeps_protected_rows_as_plain_information(self):
        before = replace(self.before, supplementary=("dev", "sudo"))
        with patch.object(groups, "read_group_summary", return_value=before), patch.object(
            groups, "_group_block_reason", return_value="",
        ), patch.object(
            groups.grp, "getgrall", return_value=self.catalog,
        ), patch.object(groups.grp, "getgrnam", side_effect=self.lookup), patch.object(
            groups, "select", return_value=SimpleNamespace(item=None),
        ) as select, patch.object(groups, "remove_user_group") as remove:
            self.screen.remove_group(None)
        rows = select.call_args.args[1]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].data, ("dev", 2001))
        self.assertIsInstance(rows[1], groups.c_menu_item)
        self.assertFalse(rows[1].choice)
        self.assertIsNone(rows[1].onSelect)
        self.assertEqual(rows[1].atRight, groups.TXT_GROUPS_READ_ONLY)
        self.assertEqual(select.call_args.kwargs["itemsOnPage"], 25)
        remove.assert_not_called()

    def test_primary_change_requires_verified_nonadmin_and_protected_gids_excluded(self):
        with patch.object(groups, "_group_block_reason", return_value=""), patch.object(
            groups.grp, "getgrall", return_value=self.catalog,
        ), patch.object(groups.grp, "getgrnam", side_effect=self.lookup), patch.object(
            groups.sshMng, "is_sudoer", return_value=False,
        ):
            for state in (True, None, False):
                with self.subTest(state=state), patch.object(
                    groups, "effective_sudo", return_value=state,
                ):
                    self.assertEqual(groups._primary_block_reason(self.before),
                                     "" if state is False else groups.TXT_GROUPS_PRIMARY_ADMIN_LOCK)
            self.assertEqual(groups._primary_choices(self.before),
                             (("dev", 2001), ("team", 2002)))
            self.assertEqual(groups._primary_block_reason(replace(
                self.before, primary_gid=27, primary_name="sudo-alias",
            )), groups.TXT_GROUPS_PRIMARY_PROTECTED)

    def test_primary_change_revalidates_and_uses_shared_primitive(self):
        after = replace(self.before, primary_gid=2002, primary_name="team")
        with patch.object(
            groups, "read_group_summary", side_effect=[self.before, self.before, after],
        ), patch.object(groups, "_primary_block_reason", return_value=""), patch.object(
            groups.grp, "getgrall", return_value=self.catalog,
        ), patch.object(groups.grp, "getgrnam", side_effect=self.lookup), patch.object(
            groups, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=("team", 2002))),
        ), patch.object(groups, "confirm", return_value=True) as confirm, patch.object(
            groups, "set_user_primary_group",
        ) as change, patch.object(groups, "effective_sudo", return_value=False):
            result = self.screen.change_primary(None)
        self.assertTrue(result.ok)
        change.assert_called_once_with("alice", "team", expected_uid=1001,
                                       expected_gid=1001, expected_target_gid=2002)
        self.assertIn("team", confirm.call_args.args[0])

    def test_primary_changed_but_new_sudo_state_requires_review(self):
        for state in (True, None):
            after = replace(self.before, primary_gid=2002, primary_name="team")
            with self.subTest(state=state), patch.object(
                groups, "read_group_summary", side_effect=[self.before, self.before, after],
            ), patch.object(groups, "_primary_block_reason", return_value=""), patch.object(
                groups.grp, "getgrall", return_value=self.catalog,
            ), patch.object(groups.grp, "getgrnam", side_effect=self.lookup), patch.object(
                groups, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=("team", 2002))),
            ), patch.object(groups, "confirm", return_value=True), patch.object(
                groups, "set_user_primary_group",
            ) as change, patch.object(groups, "effective_sudo", return_value=state):
                result = self.screen.change_primary(None)
            self.assertFalse(result.ok)
            change.assert_called_once()

    def test_primary_change_aborts_if_admin_or_account_changes(self):
        for current, reasons in (
            (replace(self.before, uid=1002), [""]),
            (self.before, ["", groups.TXT_GROUPS_PRIMARY_ADMIN_LOCK]),
        ):
            with self.subTest(current=current, reasons=reasons), patch.object(
                groups, "read_group_summary", side_effect=[self.before, current],
            ), patch.object(groups, "_primary_block_reason", side_effect=reasons), patch.object(
                groups.grp, "getgrall", return_value=self.catalog,
            ), patch.object(groups.grp, "getgrnam", side_effect=self.lookup), patch.object(
                groups, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=("team", 2002))),
            ), patch.object(groups, "confirm", return_value=True), patch.object(
                groups, "set_user_primary_group",
            ) as change:
                result = self.screen.change_primary(None)
            self.assertFalse(result.ok)
            change.assert_not_called()

    def test_add_and_remove_use_only_existing_membership_primitives(self):
        for add, selected, after in (
            (True, ("team", 2002), replace(self.before, supplementary=("dev", "team"))),
            (False, ("dev", 2001), replace(self.before, supplementary=())),
        ):
            with self.subTest(add=add), patch.object(
                groups, "read_group_summary", side_effect=[self.before, self.before, after],
            ), patch.object(
                groups, "_group_block_reason", return_value="",
            ), patch.object(
                groups.grp, "getgrall", return_value=self.catalog,
            ), patch.object(
                groups.grp, "getgrnam", side_effect=self.lookup,
            ), patch.object(
                groups, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=selected)),
            ) as select, patch.object(
                groups, "confirm", return_value=True,
            ), patch.object(
                groups, "ensure_user_group",
            ) as ensure, patch.object(
                groups, "remove_user_group",
            ) as remove:
                result = self.screen._change_group(add=add)
            self.assertTrue(result.ok)
            self.assertEqual(select.call_args.kwargs["itemsOnPage"], 25)
            if add:
                ensure.assert_called_once_with("alice", "team")
                remove.assert_not_called()
            else:
                remove.assert_called_once_with("alice", "dev")
                ensure.assert_not_called()

    def test_cancel_stale_account_and_forged_protected_selection_never_mutate(self):
        for selected, confirmed, snapshots in (
            (("team", 2002), False, [self.before]),
            (("team", 2002), True, [self.before, replace(self.before, uid=1002)]),
            (("sudo-alias", 27), True, [self.before]),
        ):
            with self.subTest(selected=selected, confirmed=confirmed), patch.object(
                groups, "read_group_summary", side_effect=snapshots,
            ), patch.object(
                groups, "_group_block_reason", return_value="",
            ), patch.object(
                groups.grp, "getgrall", return_value=self.catalog,
            ), patch.object(
                groups.grp, "getgrnam", side_effect=self.lookup,
            ), patch.object(
                groups, "select", return_value=SimpleNamespace(item=SimpleNamespace(data=selected)),
            ), patch.object(
                groups, "confirm", return_value=confirmed,
            ), patch.object(
                groups, "ensure_user_group",
            ) as ensure, patch.object(
                groups, "remove_user_group",
            ) as remove:
                self.screen._change_group(add=True)
            ensure.assert_not_called()
            remove.assert_not_called()

    def test_group_callback_rejects_read_only_user_before_selection(self):
        with patch.object(
            groups, "read_group_summary", return_value=replace(self.before, uid=0),
        ), patch.object(groups, "select") as select, patch.object(
            groups, "ensure_user_group",
        ) as ensure:
            result = self.screen._change_group(add=True)
        self.assertFalse(result.ok)
        select.assert_not_called()
        ensure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
