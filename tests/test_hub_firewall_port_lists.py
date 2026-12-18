"""Firewall named destination and port-group regression tests."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from libs.app.menus.app_40_firewall import effective_config
from libs.app.menus.app_40_firewall.compiler import (
    DesiredBlock,
    _render_block,
    compile_firewall,
    managed_digest,
)
from libs.app.menus.app_40_firewall.config import (
    FirewallConfig,
    FirewallConfigError,
    FirewallRule,
)
from libs.app.menus.app_40_firewall.effective_config import (
    resolve_local_firewall_config,
)
from libs.app.network_lists import NetworkLists
from libs.app.port_lists import PortListError, PortLists, builtin_port_lists, from_dict


class FirewallPortListTests(unittest.TestCase):
    def test_builtins_and_effective_ssh_group(self):
        builtins = builtin_port_lists()
        self.assertEqual(builtins["http"], ("80",))
        self.assertEqual(builtins["smtp"], ("25", "465", "587"))
        catalog = PortLists({"web": ("8080", "8443")})
        self.assertEqual(
            catalog.resolve(("http", "web")),
            ("80", "8080", "8443"),
        )
        self.assertEqual(
            catalog.resolve(("ssh_cfg",), ssh_ports=(2222, 2200)),
            ("2222", "2200"),
        )
        with self.assertRaises(PortListError):
            PortLists({"wide": ("80-90",)}).resolve(("http", "wide"))
        with self.assertRaises(PortListError):
            catalog.resolve(("ssh_cfg",), ssh_ports=())

    def test_direct_and_list_destination_overlap_preserves_rule_order(self):
        first = FirewallRule(
            "a" * 32, "standard", destination="198.51.100.10",
            destination_lists=("targets",), protocol="tcp", dst_ports="443",
        )
        following = FirewallRule("b" * 32, "standard", protocol="tcp", dst_ports="80")
        config = FirewallConfig(rules=(first, following))
        lists = NetworkLists({"targets": ("198.51.100.10/32", "198.51.100.11/32")})
        resolved = resolve_local_firewall_config(config, network_lists=lists)
        self.assertEqual(len(resolved.rules), 3)
        self.assertEqual(resolved.rules[0].rule_id, first.rule_id)
        self.assertEqual(resolved.rules[-1].rule_id, following.rule_id)
        self.assertEqual(resolved, resolve_local_firewall_config(config, network_lists=lists))

    def test_custom_catalog_cannot_override_builtin_name(self):
        with self.assertRaises(PortListError):
            from_dict({"version": 1, "lists": {"http": ["1234"]}})

    def test_source_destination_and_port_refs_materialize_deterministically(self):
        parent = "a" * 32
        config = FirewallConfig(rules=(FirewallRule(
            parent,
            "standard",
            source_lists=("sources",),
            destination_lists=("destinations",),
            source_port_lists=("http",),
            destination_port_lists=("mysql",),
            protocol="tcp",
        ),))
        result = resolve_local_firewall_config(
            config,
            network_lists=NetworkLists({
                "sources": ("192.0.2.0/24", "2001:db8::/64"),
                "destinations": ("198.51.100.0/24", "2001:db8:1::/64"),
            }),
            port_lists=PortLists({}),
        )
        self.assertEqual(len(result.rules), 2)
        self.assertEqual(result.rules[0].rule_id, parent)
        self.assertNotEqual(result.rules[1].rule_id, parent)
        self.assertEqual(
            tuple((item.source, item.destination) for item in result.rules),
            (
                ("192.0.2.0/24", "198.51.100.0/24"),
                ("2001:db8::/64", "2001:db8:1::/64"),
            ),
        )
        self.assertTrue(all(item.src_ports == "80" for item in result.rules))
        self.assertTrue(all(item.dst_ports == "3306" for item in result.rules))
        self.assertTrue(all(
            not item.source_lists
            and not item.destination_lists
            and not item.source_port_lists
            and not item.destination_port_lists
            for item in result.rules
        ))

    def test_destination_list_mixed_family_fails_closed(self):
        config = FirewallConfig(rules=(FirewallRule(
            "b" * 32,
            "standard",
            source_lists=("sources",),
            destination_lists=("destinations",),
            protocol="tcp",
            dst_ports="443",
        ),))
        with self.assertRaisesRegex(FirewallConfigError, "families"):
            resolve_local_firewall_config(
                config,
                network_lists=NetworkLists({
                    "sources": ("192.0.2.0/24", "2001:db8::/64"),
                    "destinations": ("198.51.100.0/24",),
                }),
            )

    def test_disabled_port_reference_does_not_load_catalog_or_sshd(self):
        config = FirewallConfig(rules=(FirewallRule(
            "c" * 32,
            "standard",
            enabled=False,
            source_port_lists=("missing",),
            protocol="tcp",
        ),))
        with patch.object(effective_config, "load_port_lists") as load, patch.object(
            effective_config, "get_ssh_ports"
        ) as ssh:
            result = resolve_local_firewall_config(config)
        load.assert_not_called()
        ssh.assert_not_called()
        self.assertEqual(result.rules[0].source_port_lists, ("missing",))

    def test_compiler_renders_rule_id_as_nonsemantic_comment(self):
        config = FirewallConfig(rules=(FirewallRule(
            "d" * 32,
            "standard",
            protocol="tcp",
            dst_ports="443",
        ),))
        block = compile_firewall(config).ipv4[-1]
        rendered = _render_block(block)
        self.assertIn("# SysApps rule-id: " + "d" * 32, rendered)
        self.assertEqual(
            managed_digest((block,)),
            managed_digest((DesiredBlock(block.kind, block.label, block.rules),)),
        )


if __name__ == "__main__":
    unittest.main()
