"""Read-only Firewall Manager Hub and menu integration tests."""
from __future__ import annotations

from contextlib import redirect_stdout
from datetime import datetime, timezone
from types import SimpleNamespace
import io
import unittest
from unittest.mock import patch

from libs.app.hub.models import HubContext
from libs.app.network_lists import NetworkLists
from libs.app.port_lists import PortLists
from libs.app.menus.app_40_firewall import hub_provider, menu_ports, menu_rules
from libs.app.menus.app_40_firewall import menu as firewall_menu
from libs.app.menus.app_40_firewall.compiler import build_candidate, compile_firewall
from libs.app.menus.app_40_firewall.config import (
    FirewallConfig,
    FirewallConfigError,
    FirewallRule,
    FirewallVpnServer,
)
from tests.test_hub_firewall_policy import before_rules, before_rules_two_servers


class HubFirewallCollectorTests(unittest.TestCase):
    def test_multigroup_cache_preserves_policy_hash_and_precedence(self):
        from dataclasses import replace
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from libs.app.hub.firewall_policy import firewall_policy_hash
        from libs.app.hub.models import HubCentralFirewallRule, HubFirewallPolicyUpdate
        from libs.app.menus.app_40_firewall.central_policy import (
            FirewallCentralPolicyError, load_central_policy_update, save_central_policy,
        )
        from libs.app.menus.app_40_firewall.composition import compose_firewall_policy

        host = "machine-test"
        rule = HubCentralFirewallRule(
            rule_uid="a" * 32, target_kind="group", position=0,
            rule_type="standard", enabled=True, source="192.0.2.3/32",
        )
        legacy = HubFirewallPolicyUpdate(
            machine_id=host, group_id=1, generated_at=datetime.now(timezone.utc),
            rules=(rule,),
        )
        multi = replace(legacy, group_ids=(1, 2))
        self.assertEqual(firewall_policy_hash(legacy), firewall_policy_hash(multi))
        second = replace(rule, rule_uid="b" * 32, source="2001:db8::3/128")
        changed = replace(multi, rules=(second, rule))
        self.assertNotEqual(firewall_policy_hash(multi), firewall_policy_hash(changed))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            save_central_policy(changed, path)
            cached = load_central_policy_update(path)
            self.assertEqual(cached.group_ids, (1, 2))
            self.assertEqual(cached.policy_hash, firewall_policy_hash(changed))
            composed = compose_firewall_policy(FirewallConfig(), cached, machine_id=host)
            self.assertEqual(composed.central_group_ids, (1, 2))
            self.assertEqual(
                tuple(item.rule_id for item in composed.config.rules),
                (rule.rule_uid, second.rule_uid),
            )
            with self.assertRaises(FirewallCentralPolicyError):
                save_central_policy(replace(changed, group_ids=(2, 1)), path)
            self.assertEqual(load_central_policy_update(path), cached)

    def test_ufw_active_service_uses_only_readonly_cli(self):
        calls = []

        def safe_cli(path: str, flag: str):
            calls.append((path, flag))
            if flag == "status":
                return SimpleNamespace(stdout="Status: active\n", returncode=0)
            if flag == "--version":
                return SimpleNamespace(stdout="ufw 0.36.2\n", returncode=0)
            self.fail("Unexpected UFW command")

        with patch.object(
            hub_provider, "_ufw_binary", return_value="/usr/sbin/ufw"
        ), patch.object(hub_provider, "_call", side_effect=safe_cli):
            snapshot = hub_provider.hub_collect(HubContext(
                datetime.now(timezone.utc), "machine-test"
            ))
        self.assertEqual(snapshot.dataset, "service")
        self.assertEqual(snapshot.source_key, "ufw")
        svc = snapshot.items[0]
        self.assertEqual(
            (svc.detected, svc.status, svc.version),
            (True, "active", "0.36.2"),
        )
        self.assertIsNone(svc.port)
        self.assertEqual(calls, [
            ("/usr/sbin/ufw", "status"),
            ("/usr/sbin/ufw", "--version"),
        ])

    def test_ufw_absent_and_command_failure_do_not_claim_active(self):
        with patch.object(
            hub_provider, "_ufw_binary", return_value=None
        ), patch.object(
            hub_provider, "_call", side_effect=AssertionError("unexpected call")
        ):
            result = hub_provider.inspect_ufw_service()
        self.assertFalse(result.detected)
        self.assertEqual(result.status, "absent")

        with patch.object(
            hub_provider, "_ufw_binary", return_value="/usr/sbin/ufw"
        ), patch.object(hub_provider, "_call", return_value=None):
            result = hub_provider.inspect_ufw_service()
        self.assertTrue(result.detected)
        self.assertEqual(result.status, "unknown")

    def test_rule_table_preserves_order_and_rule_ids_when_names_are_shortened(self):
        name = "long-rule-name-" * 4
        first = FirewallRule(
            "b" * 32, "standard", enabled=False, name=name + "one",
            source_lists=("office",), action="deny", protocol="tcp", dst_ports="443",
        )
        ban = FirewallRule("c" * 32, "vpn_ban", name="VPN ban")
        second = FirewallRule("a" * 32, "standard", name=name + "two", protocol="udp")
        screen = menu_rules.FirewallRulesMenu()
        with patch.object(
            menu_rules, "load_config", return_value=FirewallConfig(rules=(first, ban, second)),
        ):
            screen.onShowMenu()

        numbered = [item for item in screen.menu if item and item.choice.isdigit()]
        self.assertEqual([(item.choice, item.data) for item in numbered], [
            ("1", first.rule_id), ("2", second.rule_id),
        ])
        self.assertIn("…", numbered[0].label)
        self.assertIn(menu_rules.text_color("DROP", menu_rules.en_color.YELLOW), numbered[0].label)
        self.assertIn(menu_rules.text_color("ALLOW", menu_rules.en_color.GREEN), numbered[1].label)
        self.assertIn(menu_rules.text_color("TCP", menu_rules.en_color.GREEN), numbered[0].label)
        self.assertIn(menu_rules.text_color("UDP", menu_rules.en_color.CYAN), numbered[1].label)
        self.assertIn(menu_rules.text_color(
            menu_rules.TXT_FW_EDITOR_DISABLED, menu_rules.en_color.BRIGHT_BLACK,
        ), numbered[0].label)
        self.assertIn(menu_rules.text_color(
            menu_rules.TXT_FW_EDITOR_ENABLED, menu_rules.en_color.GREEN,
        ), numbered[1].label)
        for rule, item in zip((first, second), numbered, strict=True):
            context = menu_rules._rule_context(rule)
            for label in (
                menu_rules.TXT_FW_EDITOR_ENABLED_ITEM, menu_rules.TXT_FW_EDITOR_ACTION_ITEM,
                menu_rules.TXT_FW_EDITOR_CHAIN_ITEM, menu_rules.TXT_FW_EDITOR_PROTOCOL_ITEM,
            ):
                self.assertIn(context[label], item.label)
        self.assertIn("@office", numbered[0].label)
        self.assertIn("[443]", numbered[0].label)
        self.assertEqual(numbered[1].onSelect, screen.rule_action)
        self.assertIn("v", [item.choice for item in screen.menu if item])

    def test_port_table_preserves_sorted_group_choices(self):
        prefix = "long-port-group-" * 3
        first, second = prefix + "a", prefix + "b"
        catalog = PortLists({second: ("8080", "8443"), first: ("443",)})
        screen = menu_ports.PortListCatalogMenu()
        with patch.object(menu_ports, "load_port_lists", return_value=catalog):
            screen.onShowMenu()

        numbered = [item for item in screen.menu if item and item.choice.isdigit()]
        self.assertEqual([(item.choice, item.data) for item in numbered], [
            ("1", first), ("2", second),
        ])
        self.assertIn("…", numbered[0].label)
        self.assertIn("8080,8443", numbered[1].label)
        self.assertEqual(numbered[1].onSelect, screen.list_action)
        self.assertIn("a", [item.choice for item in screen.menu if item])

    def test_active_menu_prioritizes_edit_and_explicit_guarded_runtime_actions(self):
        self.assertEqual(firewall_menu._HUB_PROVIDER_KEY_, "ufw")
        self.assertTrue(callable(firewall_menu.hub_collect))
        self.assertEqual(firewall_menu.menu._VERSION_, "0.16.6")
        screen = firewall_menu.menu()
        with patch.object(
            firewall_menu,
            "inspect_ufw_service",
            return_value=SimpleNamespace(
                detected=True, status="active", version="0.36"
            ),
        ), patch.object(
            screen,
            "_apply_runtime_state",
            return_value="UP TO DATE",
        ):
            screen.onShowMenu()
        actionable = [item for item in screen.menu if getattr(item, "choice", "")]
        self.assertEqual(actionable[0].choice, "e")
        self.assertEqual(
            [item.choice for item in actionable],
            ["e", "n", "lists", "a", "v", "r", "d", "u", "i", "s", "f", "x", "p", "c", "l"],
        )
        apply_item = next(item for item in actionable if item.choice == "a")
        self.assertEqual(apply_item.atRight, "UP TO DATE")
        self.assertTrue(hasattr(firewall_menu.menu, "apply_rules"))
        self.assertTrue(hasattr(firewall_menu.menu, "disable_runtime"))
        self.assertTrue(hasattr(firewall_menu.menu, "manage_native_ufw_rules"))

    def test_firewall_ack_one_liner_preserves_standalone_sudo_fallback(self):
        screen = firewall_menu.menu()
        output = io.StringIO()
        with (
            patch.object(firewall_menu, "current_authenticated_user", return_value="alice"),
            patch.object(firewall_menu, "current_session_info", return_value=SimpleNamespace(
                ssh_connection="192.0.2.8 41000 192.0.2.9 2222",
            )),
            patch("libs.JBLibs.ssh_security.get_ssh_ports", return_value=(2222,)),
            patch("libs.JBLibs.helper.getInterfaces", return_value=()),
            patch.object(firewall_menu, "is_pending_acknowledged", return_value=True),
            patch.object(firewall_menu, "savePos"),
            patch.object(firewall_menu, "clearRow"),
            redirect_stdout(output),
        ):
            self.assertTrue(screen._acknowledge_live_apply("AABBCCDD", 9999999999))
        text = output.getvalue()
        self.assertIn("sudo sys_apps ufw AABBCCDD", text)
        self.assertIn("ControlMaster=no -o ControlPath=none", text)
        self.assertIn('-p 2222 alice@192.0.2.9 "sudo sys_apps ufw AABBCCDD"', text)

    def test_apply_runtime_state_reflects_effective_live_diff(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        compiled = compile_firewall(cfg)
        for changed, expected in (
            (True, firewall_menu.TXT_FW_APPLY_STATE_PENDING),
            (False, firewall_menu.TXT_FW_APPLY_STATE_CURRENT),
        ):
            with self.subTest(changed=changed), patch.object(
                firewall_menu, "load_config", return_value=cfg
            ), patch.object(
                firewall_menu, "load_central_policy_update", return_value=None
            ), patch.object(
                firewall_menu,
                "compose_firewall_policy",
                return_value=SimpleNamespace(config=cfg),
            ), patch.object(
                screen,
                "_build_preview_for_config",
                return_value=(
                    compiled,
                    SimpleNamespace(changed=changed),
                    None,
                ),
            ):
                self.assertIn(expected, screen._apply_runtime_state())

    def test_apply_runtime_state_marks_invalid_effective_policy_as_error(self):
        screen = firewall_menu.menu()
        with patch.object(
            firewall_menu,
            "load_config",
            side_effect=FirewallConfigError("orphan"),
        ):
            self.assertIn(
                firewall_menu.TXT_FW_APPLY_STATE_ERROR,
                screen._apply_runtime_state(),
            )

    def test_apply_runtime_state_detects_ipv6_only_change(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        compiled = compile_firewall(cfg)
        with patch.object(
            firewall_menu, "load_config", return_value=cfg
        ), patch.object(
            firewall_menu, "load_central_policy_update", return_value=None
        ), patch.object(
            firewall_menu,
            "compose_firewall_policy",
            return_value=SimpleNamespace(config=cfg),
        ), patch.object(
            screen,
            "_build_preview_for_config",
            return_value=(
                compiled,
                SimpleNamespace(changed=False),
                SimpleNamespace(changed=True),
            ),
        ):
            self.assertIn(
                firewall_menu.TXT_FW_APPLY_STATE_PENDING,
                screen._apply_runtime_state(),
            )

    def test_native_console_uses_shared_terminal_dispatcher(self):
        screen = firewall_menu.menu()
        rules = (
            SimpleNamespace(number=1, text="22/tcp ALLOW IN Anywhere"),
            SimpleNamespace(number=2, text="Apache ALLOW IN Anywhere"),
        )
        captured = {}

        def fake_terminal(**kwargs):
            captured.update(kwargs)
            ctx = firewall_menu.terminal_context(kwargs["context"])
            ctx.commands = kwargs["commands"]
            ctx.fnPrefix = kwargs["fnPrefix"]
            header_rows = list(kwargs["header"](ctx))
            self.assertIn(
                (firewall_menu.TXT_FW_LIVE_TERMINAL_TITLE.format(version="0.16.6"), "c"),
                header_rows,
            )
            self.assertIn(
                (firewall_menu.TXT_FW_NATIVE_RULES_TITLE, "c"),
                header_rows,
            )
            self.assertIn(
                ("[ 1]", "22/tcp ALLOW IN Anywhere"),
                header_rows,
            )
            self.assertIn(":list", str(list(ctx.help())))
            self.assertEqual(
                kwargs["commands"]["list"].fn(ctx, ""),
                firewall_menu.TXT_FW_CONSOLE_LIST_REFRESHED,
            )
            return None

        with patch.object(
            firewall_menu, "list_numbered_ufw_rules", return_value=rules
        ), patch.object(
            firewall_menu, "terminal", side_effect=fake_terminal
        ):
            result = screen.manage_native_ufw_rules(None)

        self.assertIsInstance(result, firewall_menu.onSelReturn)
        self.assertEqual(captured["historyKey"], "firewall-native-ufw")
        self.assertEqual(
            set(captured["commands"]),
            {"help", "srv", "info", "ver", "list", "list p"},
        )

    def test_inactive_menu_keeps_editors_and_blocks_missing_ssh_port(self):
        for reason in (
            "",
            "Missing SSH port 12345 " + "very long diagnostic text " * 12,
        ):
            screen = firewall_menu.menu()
            with self.subTest(reason=reason), patch.object(
                firewall_menu, "inspect_ufw_service",
                return_value=SimpleNamespace(
                    detected=True, status="inactive", version="0.36",
                ),
            ), patch.object(
                screen, "_activation_block_reason", return_value=reason,
            ):
                screen.onShowMenu()
            items = {item.choice: item for item in screen.menu
                     if getattr(item, "choice", "")}
            for choice in ("e", "n", "lists", "v", "f", "x", "p", "c"):
                self.assertTrue(items[choice].enabled)
            self.assertEqual(items["a"].enabled, not reason)
            self.assertEqual(
                items["a"].atRight,
                firewall_menu.TXT_FW_ACTIVATION_BLOCKED if reason
                else firewall_menu.TXT_FW_ACTIVATION_READY,
            )
            if reason:
                start = screen.menu.index(items["a"]) + 1
                stop = screen.menu.index(items["v"])
                info_rows = screen.menu[start:stop]
                self.assertGreater(len(info_rows), 1)
                self.assertTrue(all(not row.choice and row.onSelect is None
                                    for row in info_rows))
                labels = [firewall_menu.text_remove_terminal_ASCII_ESC(row.label).rstrip()
                          for row in info_rows]
                self.assertTrue(all(len(label) <= 68 for label in labels))
                self.assertIn("12345", " ".join(labels))
                self.assertIn("very long diagnostic text", " ".join(labels))
            self.assertNotIn("d", items)

    def test_inactive_callback_rechecks_ssh_preflight_before_confirmation(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        with patch.object(
            firewall_menu, "inspect_ufw_service",
            return_value=SimpleNamespace(detected=True, status="inactive"),
        ), patch.object(
            firewall_menu, "load_config", return_value=cfg,
        ), patch.object(
            firewall_menu, "load_central_policy_update", return_value=None,
        ), patch.object(
            screen, "_build_preview_for_config",
            return_value=(compile_firewall(cfg), SimpleNamespace(changed=True), None),
        ), patch.object(
            firewall_menu, "inspect_activation_ssh",
            side_effect=firewall_menu.FirewallApplyError("missing SSH port 12345"),
        ), patch.object(
            firewall_menu, "confirm",
        ) as confirm, patch.object(
            firewall_menu, "apply_local_config",
        ) as apply:
            result = screen.apply_rules(None)
        self.assertIn("12345", str(result.err))
        confirm.assert_not_called()
        apply.assert_not_called()

    def test_inactive_apply_shows_effective_preview_before_confirmation(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        composed = SimpleNamespace(config=cfg)
        compiled = compile_firewall(cfg)
        result4 = SimpleNamespace(changed=True)
        with patch.object(
            firewall_menu, "inspect_activation_ssh",
        ), patch.object(
            firewall_menu,
            "inspect_ufw_service",
            return_value=SimpleNamespace(
                detected=True, status="inactive", version="0.36"
            ),
        ), patch.object(
            firewall_menu, "load_config", return_value=cfg
        ), patch.object(
            firewall_menu, "load_central_policy_update", return_value=None
        ), patch.object(
            firewall_menu, "compose_firewall_policy", return_value=composed
        ) as compose, patch.object(
            screen,
            "_build_preview_for_config",
            return_value=(compiled, result4, None),
        ) as preview, patch.object(
            screen, "_print_preview"
        ) as render, patch.object(
            screen, "_print_pending_diff"
        ) as render_diff, patch.object(
            firewall_menu, "confirm", return_value=False
        ) as ask, patch.object(
            firewall_menu, "apply_local_config"
        ) as apply:
            screen.apply_rules(None)

        compose.assert_called_once()
        preview.assert_called_once_with(cfg)
        render.assert_called_once_with(compiled, result4, None)
        render_diff.assert_called_once_with(result4, None)
        ask.assert_called_once()
        apply.assert_not_called()

    def test_apply_aborts_if_central_policy_changed_after_preview(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        compiled = compile_firewall(cfg)
        result4 = SimpleNamespace(changed=True)
        preview_central = SimpleNamespace(
            policy_hash="a" * 64,
            policy_revision=7,
        )
        changed_central = SimpleNamespace(
            policy_hash="b" * 64,
            policy_revision=8,
        )
        with patch.object(
            firewall_menu, "inspect_activation_ssh",
        ), patch.object(
            firewall_menu,
            "inspect_ufw_service",
            return_value=SimpleNamespace(
                detected=True, status="inactive", version="0.36"
            ),
        ), patch.object(
            firewall_menu, "load_config", side_effect=[cfg, cfg]
        ), patch.object(
            firewall_menu,
            "load_central_policy_update",
            side_effect=[preview_central, changed_central],
        ), patch.object(
            firewall_menu,
            "compose_firewall_policy",
            return_value=SimpleNamespace(config=cfg),
        ), patch.object(
            screen,
            "_build_preview_for_config",
            return_value=(compiled, result4, None),
        ), patch.object(
            screen, "_print_preview"
        ), patch.object(
            screen, "_print_pending_diff"
        ), patch.object(
            firewall_menu, "confirm", return_value=True
        ), patch.object(
            firewall_menu, "apply_local_config"
        ) as apply:
            result = screen.apply_rules(None)

        apply.assert_not_called()
        self.assertFalse(result.ok)
        self.assertIn(
            firewall_menu.TXT_FW_APPLY_CENTRAL_CHANGED,
            str(result.err),
        )

    def test_active_no_change_effective_apply_skips_confirmation_and_mutation(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        compiled = compile_firewall(cfg)
        result4 = SimpleNamespace(changed=False)
        with patch.object(
            firewall_menu,
            "inspect_ufw_service",
            return_value=SimpleNamespace(
                detected=True, status="active", version="0.36"
            ),
        ), patch.object(
            firewall_menu, "load_config", return_value=cfg
        ), patch.object(
            firewall_menu, "load_central_policy_update", return_value=None
        ), patch.object(
            firewall_menu,
            "compose_firewall_policy",
            return_value=SimpleNamespace(config=cfg),
        ), patch.object(
            screen,
            "_build_preview_for_config",
            return_value=(compiled, result4, None),
        ), patch.object(
            screen, "_print_preview"
        ), patch.object(
            screen, "_print_pending_diff"
        ), patch.object(
            firewall_menu, "confirm"
        ) as ask, patch.object(
            firewall_menu, "apply_local_config"
        ) as apply:
            screen.apply_rules(None)

        ask.assert_not_called()
        apply.assert_not_called()

    def test_apply_aborts_if_local_config_changed_after_effective_preview(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig()
        changed_cfg = FirewallConfig(rules=(
            FirewallRule(
                "a" * 32,
                "standard",
                True,
                "changed",
                direction="input",
                action="allow",
                protocol="tcp",
                dst_ports="22",
            ),
        ))
        compiled = compile_firewall(cfg)
        result4 = SimpleNamespace(changed=True)
        with patch.object(
            firewall_menu, "inspect_activation_ssh",
        ), patch.object(
            firewall_menu,
            "inspect_ufw_service",
            return_value=SimpleNamespace(
                detected=True, status="inactive", version="0.36"
            ),
        ), patch.object(
            firewall_menu, "load_config", side_effect=[cfg, changed_cfg]
        ), patch.object(
            firewall_menu, "load_central_policy_update", return_value=None
        ), patch.object(
            firewall_menu,
            "compose_firewall_policy",
            return_value=SimpleNamespace(config=cfg),
        ), patch.object(
            screen,
            "_build_preview_for_config",
            return_value=(compiled, result4, None),
        ), patch.object(
            screen, "_print_preview"
        ), patch.object(
            screen, "_print_pending_diff"
        ), patch.object(
            firewall_menu, "confirm", return_value=True
        ), patch.object(
            firewall_menu, "apply_local_config"
        ) as apply:
            screen.apply_rules(None)

        apply.assert_not_called()

    def test_apply_aborts_if_shared_network_list_changed_after_preview(self):
        screen = firewall_menu.menu()
        cfg = FirewallConfig(rules=(
            FirewallRule("a" * 32, "standard", source_lists=("work",),
                         protocol="tcp", dst_ports="443"),
        ))
        before = NetworkLists({"work": ("192.0.2.0/24",)})
        after = NetworkLists({"work": ("198.51.100.0/24",)})
        with patch.object(
            firewall_menu, "inspect_ufw_service",
            return_value=SimpleNamespace(
                detected=True, status="active", version="0.36",
            ),
        ), patch.object(
            firewall_menu, "load_config", return_value=cfg,
        ), patch.object(
            firewall_menu, "load_central_policy_update", return_value=None,
        ), patch(
            "libs.app.menus.app_40_firewall.effective_config.load_network_lists",
            side_effect=(before, after),
        ) as load, patch.object(
            screen, "_build_preview_for_config",
            return_value=(None, SimpleNamespace(changed=True), None),
        ), patch.object(
            screen, "_print_preview",
        ), patch.object(
            screen, "_print_pending_diff",
        ), patch.object(
            firewall_menu, "confirm", return_value=True,
        ), patch.object(
            firewall_menu, "apply_local_config",
        ) as apply:
            result = screen.apply_rules(None)

        self.assertEqual(load.call_count, 2)
        apply.assert_not_called()
        self.assertFalse(result.ok)
        self.assertIn(firewall_menu.TXT_FW_APPLY_NODE_RED_CHANGED, str(result.err))

    def test_menu_blocks_unknown_and_absent_states(self):
        for detected, status in (
            (False, "absent"),
            (True, "unknown"),
        ):
            with self.subTest(status=status), patch.object(
                firewall_menu,
                "inspect_ufw_service",
                return_value=SimpleNamespace(
                    detected=detected, status=status, version=""
                ),
            ):
                screen = firewall_menu.menu()
                screen.onShowMenu()
                self.assertEqual(len(screen.menu), 1)
                self.assertFalse(screen.menu[0].enabled)

    def test_local_preview_exposes_no_change_without_apply(self):
        server = FirewallVpnServer(
            "1" * 32, "vpn-jb", "10.8.88.1", 23, "tun+"
        )
        cfg = FirewallConfig(
            vpn_servers=(server,),
            rules=(
                FirewallRule(
                    "a" * 32,
                    "vpn_ban",
                    True,
                    "Alice",
                    source="10.8.89.12/32",
                    vpn_server_id=server.server_id,
                ),
            ),
        )
        current = build_candidate(
            before_rules(),
            compile_firewall(cfg).ipv4,
            allow_openvpn=True,
        ).content
        screen = firewall_menu.menu()
        with patch.object(
            firewall_menu, "load_config", return_value=cfg
        ), patch.object(
            firewall_menu._BEFORE_RULES.__class__,
            "read_text",
            return_value=current,
        ), patch.object(
            firewall_menu,
            "_BEFORE6_RULES",
            SimpleNamespace(is_file=lambda: False),
        ), patch.object(
            firewall_menu, "anyKey"
        ), redirect_stdout(io.StringIO()) as output:
            screen.preview_local_config(None)

        self.assertIn("IPv4", output.getvalue())
        self.assertIn("NO_CHANGE", output.getvalue())

    def test_preview_detects_stale_block_when_local_ban_is_disabled(self):
        server = FirewallVpnServer(
            "3" * 32, "vpn-jb", "10.8.88.1", 23, "tun+"
        )
        cfg = FirewallConfig(
            vpn_servers=(server,),
            rules=(
                FirewallRule(
                    "c" * 32,
                    "vpn_ban",
                    False,
                    "Alice",
                    source="10.8.89.12/32",
                    vpn_server_id=server.server_id,
                ),
            ),
        )
        screen = firewall_menu.menu()
        with patch.object(
            firewall_menu, "load_config", return_value=cfg
        ), patch.object(
            firewall_menu._BEFORE_RULES.__class__,
            "read_text",
            return_value=before_rules(),
        ), patch.object(
            firewall_menu,
            "_BEFORE6_RULES",
            SimpleNamespace(is_file=lambda: False),
        ), patch.object(
            firewall_menu, "anyKey"
        ), redirect_stdout(io.StringIO()) as output:
            screen.preview_local_config(None)
        self.assertIn("CHANGED", output.getvalue())

    def test_preview_compiler_preserves_each_vpn_server_interface(self):
        server = FirewallVpnServer(
            "2" * 32, "vpn-two", "10.9.88.1", 23, "tun9"
        )
        cfg = FirewallConfig(
            vpn_servers=(server,),
            rules=(
                FirewallRule(
                    "b" * 32,
                    "vpn_ban",
                    True,
                    "Carol",
                    source="10.9.89.12/32",
                    vpn_server_id=server.server_id,
                ),
            ),
        )
        compiled = compile_firewall(cfg)
        self.assertTrue(all("tun9" in rule for rule in compiled.ipv4[0].rules))

    def test_menu_inspect_lists_multiple_openvpn_blocks_readonly(self):
        screen = firewall_menu.menu()
        with patch.object(
            firewall_menu._BEFORE_RULES.__class__,
            "read_text",
            return_value=before_rules_two_servers(),
        ) as reading, patch.object(
            firewall_menu, "anyKey"
        ), redirect_stdout(io.StringIO()) as output:
            result = screen.inspect_rules(None)
        reading.assert_called_once()
        self.assertIn("vpn-jb", output.getvalue())
        self.assertIn("vpn-two", output.getvalue())
        self.assertIn("2", output.getvalue())
        self.assertIsNotNone(result)


if __name__ == "__main__":
    unittest.main()
