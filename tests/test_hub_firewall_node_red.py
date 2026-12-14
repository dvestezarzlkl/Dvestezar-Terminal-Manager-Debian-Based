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
            "resolve_node_red_access",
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
