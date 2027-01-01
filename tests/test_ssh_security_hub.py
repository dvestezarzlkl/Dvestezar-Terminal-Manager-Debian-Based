from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from libs.JBLibs.ssh_security import (
    AdminAccountState,
    PasswordState,
    SshEffectiveConfig,
    TotpState,
)
from libs.app.hub.database import HubDatabase
from libs.app.hub.models import (
    HubContext,
    HubProviderSnapshot,
    HubSshSecurityAccount,
)
from libs.app.hub.settings import HubSettings
from libs.app.hub.sys_hub_plg import ssh_security_accounts as collector
from libs.app.menus.app_30_ssh.security_summary import summarize_account
from libs.app.menus.app_30_ssh import menu_admin_security as admin_menu
from libs.app.hub.menu_ssh_security import HubSshSecurityInventoryMenu


def _state(
    username: str,
    *,
    uid0: bool = False,
    sudo: bool = True,
    keys: int = 1,
    password: PasswordState | None = None,
    totp: TotpState | None = None,
    ssh: SshEffectiveConfig | None = None,
    nopasswd: bool = False,
) -> AdminAccountState:
    return AdminAccountState(
        username=username,
        uid=0 if uid0 else 1000,
        uid0=uid0,
        sudo_group=sudo,
        effective_sudo=True if sudo or uid0 else False,
        sudo_nopasswd_managed=nopasswd,
        authorized_keys=keys,
        password=password or PasswordState("L", None, True),
        totp=totp or TotpState(False, False, False, False, False),
        effective_ssh=ssh or SshEffectiveConfig(
            permit_root_login="without-password" if uid0 else "",
            password_authentication="no",
            pubkey_authentication="yes",
            kbd_interactive_authentication="no",
            authentication_methods="publickey",
        ),
    )


class SshSecuritySummaryTests(unittest.TestCase):
    def test_password_short_labels_distinguish_lock_set_and_none(self):
        locked = summarize_account(_state(
            "locked",
            password=PasswordState("L", None, True),
        ))
        password_set = summarize_account(_state(
            "set",
            password=PasswordState("P", True, False),
        ))
        no_password = summarize_account(_state(
            "none",
            password=PasswordState("NP", False, False),
        ))
        self.assertEqual(locked.password_state, "LOCK")
        self.assertEqual(password_set.password_state, "SET")
        self.assertEqual(no_password.password_state, "NONE")

    def test_locked_root_compact_auth_uses_short_labels(self):
        state = _state(
            "root",
            uid0=True,
            ssh=SshEffectiveConfig(
                permit_root_login="without-password",
                password_authentication="yes",
                pubkey_authentication="yes",
                kbd_interactive_authentication="no",
                authentication_methods="any",
            ),
        )
        summary = summarize_account(state)
        self.assertEqual(summary.password_state, "LOCK")
        self.assertEqual(summary.auth_compact, "K:Y P:Y I:N M:any R:key")
        self.assertEqual(summary.risk, "OK")

    def test_keyboard_interactive_without_managed_totp_is_warning(self):
        state = _state(
            "admin",
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="no",
                pubkey_authentication="yes",
                kbd_interactive_authentication="yes",
                authentication_methods="publickey,keyboard-interactive",
            ),
        )
        summary = summarize_account(state)
        self.assertEqual(summary.risk, "WARN")
        self.assertIn("keyboard-interactive", summary.risk_reason)


    def test_password_only_sudo_account_is_critical(self):
        state = _state(
            "admin",
            keys=0,
            password=PasswordState("P", True, False),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="yes",
                pubkey_authentication="yes",
                kbd_interactive_authentication="no",
                authentication_methods="any",
            ),
        )
        summary = summarize_account(state)
        self.assertEqual(summary.risk, "CRIT")
        self.assertIn("password-only", summary.risk_reason)

    def test_locked_sudo_without_keys_or_interactive_login_is_ok(self):
        state = _state(
            "modbus_client_test",
            keys=0,
            password=PasswordState("L", True, True),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="yes",
                pubkey_authentication="yes",
                kbd_interactive_authentication="no",
                authentication_methods="any",
            ),
        )
        summary = summarize_account(state)
        self.assertEqual(summary.password_state, "LOCK")
        self.assertEqual(summary.authorized_keys, 0)
        self.assertEqual(summary.auth_compact, "K:Y P:Y I:N M:any")
        self.assertEqual(summary.risk, "OK")
        self.assertIn("no active supported credentials", summary.risk_reason)

    def test_secure_cidr_profile_with_managed_nopasswd_remains_warning(self):
        state = _state(
            "dvestezar",
            keys=1,
            password=PasswordState("P", True, False),
            totp=TotpState(True, True, True, True, True, True),
            nopasswd=True,
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="no",
                pubkey_authentication="no",
                kbd_interactive_authentication="no",
                authentication_methods="any",
                use_pam="yes",
            ),
        )
        summary = summarize_account(
            state,
            totp_required=True,
            source_restricted=True,
            profile_secure=True,
        )
        self.assertEqual(summary.totp_state, "ON")
        self.assertEqual(summary.risk, "WARN")
        self.assertIn("NOPASSWD", summary.risk_reason)

    def test_enforced_totp_is_on_and_satisfies_keyboard_interactive(self):
        state = _state(
            "admin",
            totp=TotpState(True, True, True, True, True),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="no",
                pubkey_authentication="yes",
                kbd_interactive_authentication="yes",
                authentication_methods="publickey,keyboard-interactive:pam",
                use_pam="yes",
            ),
        )
        summary = summarize_account(state, totp_required=True)
        self.assertEqual(summary.totp_state, "ON")
        self.assertEqual(summary.risk, "OK")

    def test_legacy_required_pam_totp_is_secure_without_key(self):
        state = _state(
            "legacy-admin",
            keys=0,
            password=PasswordState("P", True, False),
            totp=TotpState(True, True, True, True, True, True),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="yes",
                pubkey_authentication="yes",
                kbd_interactive_authentication="yes",
                authentication_methods="any",
                use_pam="yes",
            ),
        )
        summary = summarize_account(state)
        self.assertEqual(summary.totp_state, "ON")
        self.assertEqual(summary.risk, "OK")
        self.assertEqual(summary.risk_reason, "")

    def test_cidr_hardened_password_totp_is_ok_plus(self):
        state = _state(
            "legacy-admin",
            keys=0,
            password=PasswordState("P", True, False),
            totp=TotpState(True, True, True, True, True, True),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="yes",
                pubkey_authentication="no",
                kbd_interactive_authentication="yes",
                authentication_methods="any",
                use_pam="yes",
            ),
        )
        summary = summarize_account(state, source_restricted=True)
        self.assertEqual(summary.totp_state, "ON")
        self.assertEqual(summary.risk, "OK+")
        self.assertIn("CIDR", summary.risk_reason)

    def test_locked_root_key_with_cidr_is_ok_plus(self):
        state = _state(
            "root",
            uid0=True,
            ssh=SshEffectiveConfig(
                permit_root_login="yes",
                password_authentication="yes",
                pubkey_authentication="yes",
                kbd_interactive_authentication="yes",
                authentication_methods="any",
                use_pam="yes",
            ),
        )
        summary = summarize_account(state, source_restricted=True)
        self.assertEqual(summary.password_state, "LOCK")
        self.assertEqual(summary.risk, "OK+")

    def test_source_aware_secure_profile_overrides_denied_localhost_probe(self):
        state = _state(
            "admin",
            keys=0,
            password=PasswordState("P", True, False),
            totp=TotpState(True, True, True, True, True, True),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="no",
                pubkey_authentication="no",
                kbd_interactive_authentication="no",
                authentication_methods="any",
                use_pam="yes",
            ),
        )
        summary = summarize_account(
            state,
            totp_required=True,
            source_restricted=True,
            profile_secure=True,
        )
        self.assertEqual(summary.auth_compact, "K:N P:N I:N M:any")
        self.assertEqual(summary.totp_state, "ON")
        self.assertEqual(summary.risk, "OK+")
        self.assertIn("CIDR", summary.risk_reason)

    def test_required_pam_totp_without_usepam_does_not_downgrade_critical(self):
        state = _state(
            "legacy-admin",
            keys=0,
            password=PasswordState("P", True, False),
            totp=TotpState(True, True, True, True, True, True),
            ssh=SshEffectiveConfig(
                permit_root_login="",
                password_authentication="yes",
                pubkey_authentication="yes",
                kbd_interactive_authentication="yes",
                authentication_methods="any",
                use_pam="no",
            ),
        )
        summary = summarize_account(state)
        self.assertEqual(summary.totp_state, "READY")
        self.assertEqual(summary.risk, "CRIT")
        self.assertIn("password-only", summary.risk_reason)


class SshSecurityCollectorTests(unittest.TestCase):
    def test_collector_exports_sanitized_per_account_inventory(self):
        states = (
            _state("root", uid0=True),
            _state("admin", keys=0, password=PasswordState("P", True, False)),
        )
        with patch.object(collector, "inspect_admin_accounts", return_value=states):
            snapshot = collector.hub_collect(
                HubContext(generated_at=SimpleNamespace(), machine_id="machine-1")
            )
        self.assertEqual(snapshot.source_key, "ssh_security_accounts")
        self.assertEqual(snapshot.dataset, "ssh_security_accounts")
        self.assertEqual(snapshot.min_schema_version, 11)
        self.assertEqual(len(snapshot.items), 2)
        self.assertTrue(all(isinstance(item, HubSshSecurityAccount) for item in snapshot.items))
        self.assertEqual(snapshot.items[0].username, "root")
        self.assertEqual(snapshot.items[1].risk, "WARN")
        self.assertFalse(hasattr(snapshot.items[0], "password_hash"))
        self.assertFalse(hasattr(snapshot.items[0], "totp_secret"))


class _Cursor:
    def __init__(self):
        self.execute_calls = []
        self.executemany_calls = []
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        self.execute_calls.append((sql, params))

    def executemany(self, sql, rows):
        rows = list(rows)
        self.executemany_calls.append((sql, rows))

    def fetchone(self):
        return (7,)

    def fetchall(self):
        return list(self.rows)


class _Connection:
    def __init__(self, cursor):
        self._cursor = cursor
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return self._cursor

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class SshSecurityDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.settings = HubSettings(
            enabled=True,
            host="db.internal.example",
            port=3306,
            user="sysapps",
            password="secret",
            database="sys_apps",
            prefix="hub_",
            connect_timeout=3,
            auto_sync=True,
        )
        self.db = HubDatabase(self.settings)

    def _bind(self, cursor):
        connection = _Connection(cursor)

        @contextmanager
        def connect(include_database=True):
            del include_database
            yield connection

        self.db.connect = connect
        return connection

    @staticmethod
    def _item(username="root", risk="WARN", totp_state="OFF"):
        return HubSshSecurityAccount(
            username=username,
            role="UID0" if username == "root" else "SUDO",
            authorized_keys=1,
            password_state="LOCK",
            totp_state=totp_state,
            pubkey_auth="yes",
            password_auth="yes",
            kbd_interactive_auth="no",
            authentication_methods="any",
            permit_root_login="without-password" if username == "root" else "",
            sudo_nopasswd=False,
            risk=risk,
            risk_reason="test",
        )

    def test_writer_replaces_only_current_host_inventory(self):
        cursor = _Cursor()
        connection = self._bind(cursor)
        snapshot = HubProviderSnapshot(
            "ssh_security_accounts",
            "ssh_security_accounts",
            (self._item(), self._item("admin", "OK")),
            min_schema_version=11,
        )
        result = self.db.sync_provider("machine-1", snapshot)
        self.assertEqual(result.item_count, 2)
        self.assertEqual(connection.commits, 1)
        self.assertEqual(connection.rollbacks, 0)
        delete_sql = [sql for sql, _ in cursor.execute_calls if "DELETE FROM" in sql]
        self.assertEqual(len(delete_sql), 1)
        self.assertIn("hub_ssh_security_accounts", delete_sql[0])
        self.assertEqual(len(cursor.executemany_calls), 1)
        self.assertEqual(len(cursor.executemany_calls[0][1]), 2)

    def test_writer_accepts_enforced_totp_state(self):
        cursor = _Cursor()
        self._bind(cursor)
        snapshot = HubProviderSnapshot(
            "ssh_security_accounts",
            "ssh_security_accounts",
            (self._item("admin", "OK", "ON"),),
            min_schema_version=11,
        )
        result = self.db.sync_provider("machine-1", snapshot)
        self.assertEqual(result.item_count, 1)
        self.assertEqual(cursor.executemany_calls[0][1][0][5], "ON")

    def test_writer_preserves_cidr_restricted_account_risk(self) -> None:
        cursor = _Cursor()
        connection = self._bind(cursor)
        snapshot = HubProviderSnapshot(
            "ssh_security_accounts",
            "ssh_security_accounts",
            (self._item("admin", "OK+"),),
            min_schema_version=11,
        )

        result = self.db.sync_provider("machine-1", snapshot)

        self.assertEqual(result.item_count, 1)
        self.assertEqual(connection.commits, 1)
        self.assertEqual(cursor.executemany_calls[0][1][0][12], "OK+")

    def test_writer_rejects_duplicate_username_before_database_change(self):
        cursor = _Cursor()
        connection = self._bind(cursor)
        snapshot = HubProviderSnapshot(
            "ssh_security_accounts",
            "ssh_security_accounts",
            (self._item(), self._item()),
            min_schema_version=11,
        )
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.db.sync_provider("machine-1", snapshot)
        self.assertEqual(connection.commits, 0)
        self.assertEqual(cursor.execute_calls, [])

    def test_central_list_can_filter_by_risk(self):
        cursor = _Cursor()
        cursor.rows = [(
            "machine-1", "host-a", "host-a.example", "10.0.0.1",
            "root", "UID0", 1, "LOCK", "OFF", "yes", "yes", "no",
            "any", "without-password", 0, "WARN", "test", None,
        )]
        self._bind(cursor)
        rows = self.db.list_ssh_security_accounts("warn")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].machine_id, "machine-1")
        self.assertEqual(rows[0].account.username, "root")
        self.assertEqual(rows[0].account.risk, "WARN")
        sql, params = cursor.execute_calls[-1]
        self.assertIn("a.risk=%s", sql)
        self.assertEqual(params, ("WARN",))


    def test_central_list_accepts_ok_plus_filter(self):
        cursor = _Cursor()
        self._bind(cursor)
        rows = self.db.list_ssh_security_accounts("ok+")
        self.assertEqual(rows, ())
        sql, params = cursor.execute_calls[-1]
        self.assertIn("a.risk=%s", sql)
        self.assertEqual(params, ("OK+",))

    def test_central_list_rejects_unknown_risk_filter(self):
        cursor = _Cursor()
        connection = self._bind(cursor)
        with self.assertRaisesRegex(ValueError, "risk filter"):
            self.db.list_ssh_security_accounts("danger")
        self.assertEqual(cursor.execute_calls, [])
        self.assertEqual(connection.commits, 0)


class SshSecurityMenuTests(unittest.TestCase):
    def test_local_audit_keeps_paged_choice_and_opens_bounded_legend(self):
        screen = admin_menu.menu_admin_security()
        screen.pageItemsCount = 1
        screen.page = 1
        long_name = "long-administrator-account"
        summary = SimpleNamespace(
            username=long_name, role="SUDO", authorized_keys=2, password_state="SET",
            totp_state="UNSAFE", auth_compact="K:Y P:N I:N M:publickey,keyboard-interactive", risk="WARN",
        )
        states = [(SimpleNamespace(username="root"), summary), (SimpleNamespace(username=long_name), summary)]
        selected = SimpleNamespace(userName=long_name)
        with (
            patch.object(screen, "_setAppHeader"),
            patch.object(screen, "_collect", return_value=states),
            patch.object(admin_menu, "sshUser", return_value=selected) as build_user,
        ):
            screen.onShowMenu()

        build_user.assert_called_once_with(long_name)
        item = next(item for item in screen.menu if item and item.choice == "0")
        self.assertIs(item.data.selectedUser, selected)
        cells = [cell.strip() for cell in item.label.split("|")]
        self.assertEqual(len(cells[0]), 20)
        self.assertEqual(len(cells[5]), 32)
        self.assertTrue(cells[0].endswith("…") and cells[5].endswith("…"))
        self.assertIn((admin_menu.TXT_ADMIN_PAGE, "2 / 2"), screen.afterMenu)
        self.assertEqual(len(screen.afterMenu), 3)
        width = screen._c_menu__print(toOut=[])
        self.assertLessEqual(width, 110)

        legend = next(item.onSelect for item in screen.menu if item and item.choice == "l")
        legend.onShowMenu()
        self.assertTrue(any("UNSAFE" in item.label for item in legend.menu))
        self.assertTrue(any("OK+" in item.label for item in legend.menu))
        self.assertTrue(any("LOCK" in item.label for item in legend.menu))
        self.assertFalse(any(item.choice for item in legend.menu))
        self.assertLessEqual(legend._c_menu__print(toOut=[]), 100)

    def test_local_admin_table_pages_by_25(self):
        screen = admin_menu.menu_admin_security()
        self.assertEqual(screen._max_page(0), 0)
        self.assertEqual(screen._max_page(25), 0)
        self.assertEqual(screen._max_page(26), 1)
        self.assertEqual(screen._max_page(51), 2)

    def test_local_admin_filter_matches_effective_auth_and_user(self):
        root = _state("root", uid0=True)
        admin = _state("dvestezar")
        screen = admin_menu.menu_admin_security()
        with patch.object(admin_menu, "inspect_admin_accounts", return_value=(root, admin)):
            screen.filterText = "root"
            rows = screen._collect()
            self.assertEqual([row[0].username for row in rows], ["root"])
            screen.filterText = "M:publickey dve"
            self.assertEqual([row[0].username for row in screen._collect()], ["dvestezar"])
            screen.filterText = "M:publickey"
            rows = screen._collect()
            self.assertEqual(len(rows), 2)

    def test_hub_inventory_menu_pages_by_25(self):
        screen = HubSshSecurityInventoryMenu()
        self.assertEqual(screen._max_page(25), 0)
        self.assertEqual(screen._max_page(26), 1)


if __name__ == "__main__":
    unittest.main()
