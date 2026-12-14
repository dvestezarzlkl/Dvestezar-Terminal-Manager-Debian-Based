"""Node-RED to Firewall Manager binding regression tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from libs.app.network_lists import NetworkLists

from libs.app.hub.models import HubContext
from libs.app.hub.sys_hub_plg import firewall_rules
from libs.app.menus.app_40_firewall.config import (
    FirewallConfig,
    FirewallConfigError,
    FirewallNodeRedAccess,
    FirewallRule,
    normalize_config,
    load_config,
    save_config,
)
from libs.app.menus.app_40_firewall.compiler import compile_firewall
from libs.app.menus.app_40_firewall.effective_config import resolve_local_firewall_config
from libs.app.menus.app_40_firewall.policy import FirewallPolicyError
from libs.app.menus.app_40_firewall.node_red_access import (
    NodeRedInstance,
    resolve_node_red_access,
)


class FirewallNodeRedAccessTests(unittest.TestCase):
    def test_v2_config_migrates_to_v4_without_node_red_policy(self):
        cfg = normalize_config({
            "version": 2,
            "vpn_servers": [],
            "rules": [],
        })
        self.assertEqual(cfg.version, 4)
        self.assertEqual(cfg.node_red_access, ())

    def test_v3_direct_bindings_migrate_without_references(self):
        cfg = normalize_config({
            "version": 3,
            "node_red_access": [{
                "system_user": "node1",
                "enabled": True,
                "sources": ["192.0.2.10"],
            }],
        })
        self.assertEqual(cfg.version, 4)
        self.assertEqual(cfg.node_red_access[0].sources, ("192.0.2.10/32",))
        self.assertEqual(cfg.node_red_access[0].source_lists, ())

    def test_shared_refs_roundtrip_resolve_and_track_effective_changes(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "node1", True, False, ("192.0.2.10/32",), ("work", "vpn")
            ),
        ))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "firewall.json"
            save_config(cfg, path)
            loaded = load_config(path)
        self.assertEqual(loaded, cfg)
        instances = (NodeRedInstance("node1", "Hall", 1880),)
        first = resolve_node_red_access(
            loaded, instances=instances,
            network_lists=NetworkLists({
                "work": ("192.0.2.10/32", "2001:db8::/64"),
                "vpn": ("198.51.100.0/24",),
            }),
        )
        self.assertEqual(
            tuple(rule.source for rule in first.rules),
            ("192.0.2.10/32", "2001:db8::/64", "198.51.100.0/24"),
        )
        second = resolve_node_red_access(
            loaded, instances=instances,
            network_lists=NetworkLists({
                "work": ("192.0.2.10/32", "2001:db8:1::/64"),
                "vpn": ("198.51.100.0/24",),
            }),
        )
        self.assertNotEqual(first, second)
        self.assertEqual(first.rules[0].rule_id, second.rules[0].rule_id)
        self.assertEqual(loaded.rules, ())
        self.assertEqual(loaded.node_red_access[0].source_lists, ("work", "vpn"))

    def test_reference_only_binding_and_explicit_any_validation(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess("node1", True, False, (), ("work",)),
        ))
        resolved = resolve_node_red_access(
            cfg, instances=(NodeRedInstance("node1", "Hall", 1880),),
            network_lists=NetworkLists({"work": ("192.0.2.1/32",)}),
        )
        self.assertEqual(resolved.rules[0].source, "192.0.2.1/32")
        with self.assertRaisesRegex(FirewallConfigError, "ANY"):
            normalize_config(FirewallConfig(node_red_access=(
                FirewallNodeRedAccess("node1", True, True, (), ("work",)),
            )))

    def test_invalid_missing_empty_and_unrestricted_refs_fail_closed(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess("node1", True, False, (), ("work",)),
        ))
        for lists in ({}, {"work": ()}, {"work": ("bad",)}, {"work": ("::/0",)}):
            with self.subTest(lists=lists), self.assertRaises(FirewallConfigError):
                resolve_node_red_access(
                    cfg, instances=(NodeRedInstance("node1", "Hall", 1880),),
                    network_lists=NetworkLists(lists),
                )

    def test_disabled_missing_ref_does_not_read_catalog(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess("node1", False, False, (), ("missing",)),
        ))
        with patch(
            "libs.app.menus.app_40_firewall.node_red_access.load_network_lists"
        ) as load:
            self.assertEqual(resolve_node_red_access(cfg).rules, ())
        load.assert_not_called()

    def test_standard_and_node_red_share_one_catalog_snapshot(self):
        cfg = FirewallConfig(
            rules=(
                FirewallRule("a" * 32, "standard", source_lists=("work",),
                             protocol="tcp", dst_ports="443"),
                FirewallRule("b" * 32, "standard", protocol="tcp", dst_ports="80"),
            ),
            node_red_access=(
                FirewallNodeRedAccess("node1", True, False, (), ("work",)),
            ),
        )
        catalog = NetworkLists({"work": ("192.0.2.0/24", "2001:db8::/64")})
        with patch(
            "libs.app.menus.app_40_firewall.effective_config.load_network_lists",
            return_value=catalog,
        ) as load:
            resolved = resolve_local_firewall_config(
                cfg, instances=(NodeRedInstance("node1", "Hall", 1880),),
            )
        load.assert_called_once()
        self.assertEqual(len(resolved.rules), 5)
        self.assertEqual(resolved.rules[0].rule_id, "a" * 32)
        self.assertEqual(resolved.rules[2].rule_id, "b" * 32)
        self.assertEqual(tuple(rule.source for rule in resolved.rules),
                         ("192.0.2.0/24", "2001:db8::/64", "",
                          "192.0.2.0/24", "2001:db8::/64"))
        self.assertTrue(all(not rule.source_lists for rule in resolved.rules))
        self.assertEqual(cfg.rules[0].source_lists, ("work",))
        compiled = compile_firewall(resolved)
        self.assertTrue(compiled.explicit_ipv6)
        self.assertIn("192.0.2.0/24", compiled.ipv4[-1].rules[0])
        self.assertIn("2001:db8::/64", compiled.ipv6[-1].rules[0])

    def test_standard_reference_ids_fail_closed_on_collision(self):
        cfg = FirewallConfig(rules=(
            FirewallRule("a" * 32, "standard", source_lists=("work",),
                         protocol="tcp", dst_ports="443"),
        ))
        catalog = NetworkLists({"work": ("192.0.2.0/24", "2001:db8::/64")})
        effective = resolve_local_firewall_config(cfg, network_lists=catalog)
        collision = FirewallRule(effective.rules[1].rule_id, "standard")
        with self.assertRaisesRegex(FirewallConfigError, "collision"):
            resolve_local_firewall_config(
                FirewallConfig(rules=(*cfg.rules, collision)),
                network_lists=catalog,
            )

    def test_standard_refs_never_compile_as_any(self):
        cfg = FirewallConfig(rules=(
            FirewallRule("a" * 32, "standard", source_lists=("work",),
                         protocol="tcp", dst_ports="443"),
        ))
        with self.assertRaisesRegex(FirewallPolicyError, "Unresolved"):
            compile_firewall(cfg)
        for catalog in ({}, {"work": ()}, {"work": ("0.0.0.0/0",)}):
            with self.subTest(catalog=catalog), self.assertRaises(FirewallConfigError):
                resolve_local_firewall_config(
                    cfg, network_lists=NetworkLists(catalog),
                )

    def test_standard_refs_keep_direct_source_and_reject_mixed_destination_family(self):
        cfg = FirewallConfig(rules=(
            FirewallRule("a" * 32, "standard", source="198.51.100.1",
                         source_lists=("work",), protocol="tcp", dst_ports="443"),
        ))
        catalog = NetworkLists({"work": ("192.0.2.0/24", "2001:db8::/64")})
        result = resolve_local_firewall_config(cfg, network_lists=catalog)
        self.assertEqual(tuple(rule.source for rule in result.rules),
                         ("192.0.2.0/24", "2001:db8::/64", "198.51.100.1/32"))
        with self.assertRaisesRegex(FirewallConfigError, "families"):
            resolve_local_firewall_config(FirewallConfig(rules=(
                FirewallRule("a" * 32, "standard", destination="192.0.2.1",
                             source_lists=("work",), protocol="tcp", dst_ports="443"),
            )), network_lists=catalog)

    def test_disabled_standard_ref_does_not_read_catalog_or_compile_any(self):
        cfg = FirewallConfig(rules=(
            FirewallRule("a" * 32, "standard", enabled=False,
                         source_lists=("missing",), protocol="tcp", dst_ports="443"),
        ))
        with patch(
            "libs.app.menus.app_40_firewall.effective_config.load_network_lists"
        ) as load:
            resolved = resolve_local_firewall_config(cfg)
        load.assert_not_called()
        self.assertEqual(compile_firewall(resolved).ipv4[-1].rules, ())
        self.assertEqual(compile_firewall(resolved).ipv6[-1].rules, ())

    def test_enabled_binding_requires_explicit_source_or_any(self):
        with self.assertRaisesRegex(FirewallConfigError, "source policy"):
            normalize_config({
                "version": 3,
                "vpn_servers": [],
                "rules": [],
                "node_red_access": [{
                    "system_user": "node1",
                    "enabled": True,
                    "allow_any": False,
                    "sources": [],
                }],
            })

    def test_multi_cidr_resolves_current_port_ipv4_and_ipv6(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "node1",
                True,
                False,
                ("192.0.2.0/24", "2001:db8::/64"),
            ),
        ))
        resolved = resolve_node_red_access(
            cfg,
            instances=(NodeRedInstance("node1", "Hall", 1880),),
        )
        generated = resolved.rules
        self.assertEqual(len(generated), 2)
        self.assertEqual(
            {(rule.source, rule.protocol, rule.dst_ports) for rule in generated},
            {
                ("192.0.2.0/24", "tcp", "1880"),
                ("2001:db8::/64", "tcp", "1880"),
            },
        )

    def test_current_node_red_port_is_not_stored_in_binding(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "node1",
                True,
                False,
                ("192.0.2.10/32",),
            ),
        ))
        first = resolve_node_red_access(
            cfg,
            instances=(NodeRedInstance("node1", "Hall", 1880),),
        )
        second = resolve_node_red_access(
            cfg,
            instances=(NodeRedInstance("node1", "Hall", 2880),),
        )
        self.assertEqual(first.rules[0].dst_ports, "1880")
        self.assertEqual(second.rules[0].dst_ports, "2880")
        self.assertEqual(first.rules[0].rule_id, second.rules[0].rule_id)

    def test_any_is_explicit_and_expands_to_family_neutral_rule(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess("node1", True, True, ()),
        ))
        resolved = resolve_node_red_access(
            cfg,
            instances=(NodeRedInstance("node1", "Hall", 1880),),
        )
        self.assertEqual(len(resolved.rules), 1)
        self.assertEqual(resolved.rules[0].source, "")
        self.assertEqual(resolved.rules[0].dst_ports, "1880")

    def test_disabled_binding_adds_no_rule(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "node1",
                False,
                False,
                ("192.0.2.10/32",),
            ),
        ))
        self.assertEqual(resolve_node_red_access(cfg).rules, ())

    def test_enabled_orphan_fails_closed(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "missing",
                True,
                False,
                ("192.0.2.10/32",),
            ),
        ))
        with self.assertRaisesRegex(FirewallConfigError, "missing instance"):
            resolve_node_red_access(cfg, instances=())

    def test_generated_rule_cannot_collide_with_user_rule(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "node1",
                True,
                False,
                ("192.0.2.10/32",),
            ),
        ))
        first = resolve_node_red_access(
            cfg,
            instances=(NodeRedInstance("node1", "Hall", 1880),),
        ).rules[0]
        cfg = FirewallConfig(
            rules=(FirewallRule(
                first.rule_id,
                "standard",
                True,
                "user",
                protocol="tcp",
                dst_ports="22",
            ),),
            node_red_access=cfg.node_red_access,
        )
        with self.assertRaisesRegex(FirewallConfigError, "collision"):
            resolve_node_red_access(
                cfg,
                instances=(NodeRedInstance("node1", "Hall", 1880),),
            )

    def test_hub_provider_publishes_resolved_rules(self):
        cfg = FirewallConfig(node_red_access=(
            FirewallNodeRedAccess(
                "node1",
                True,
                False,
                ("192.0.2.10/32",),
            ),
        ))
        resolved = resolve_node_red_access(
            cfg,
            instances=(NodeRedInstance("node1", "Hall", 1880),),
        )
        with patch.object(firewall_rules, "load_config", return_value=cfg), patch.object(
            firewall_rules,
            "resolve_local_firewall_config",
            return_value=resolved,
        ):
            snapshot = firewall_rules.hub_collect(
                HubContext(None, "machine-test")
            )
        self.assertEqual(len(snapshot.items), 1)
        self.assertEqual(snapshot.items[0].source, "192.0.2.10/32")
        self.assertEqual(snapshot.items[0].dst_ports, "1880")


if __name__ == "__main__":
    unittest.main()
