from __future__ import annotations

import unittest

from libs.app.menus.app_40_firewall.compiler import build_candidate, compile_firewall
from libs.app.menus.app_40_firewall.config import FirewallConfig, FirewallRule
from libs.app.menus.app_40_firewall.firewall_diff import firewall_candidate_diff



def before_rules() -> str:
    return """# rules.before
*filter
:ufw-before-input - [0:0]
# End required lines
COMMIT
"""


class FirewallDiffTests(unittest.TestCase):
    def test_exact_diff_shows_removed_and_added_semantic_rules(self):
        old = FirewallConfig(rules=(
            FirewallRule(
                "a" * 32,
                "standard",
                True,
                "ssh-old",
                direction="input",
                action="allow",
                protocol="tcp",
                dst_ports="22",
            ),
        ))
        new = FirewallConfig(rules=(
            FirewallRule(
                "b" * 32,
                "standard",
                True,
                "https-new",
                direction="input",
                action="allow",
                protocol="tcp",
                dst_ports="443",
            ),
        ))

        current = build_candidate(
            before_rules(),
            compile_firewall(old).ipv4,
            allow_openvpn=True,
        ).content
        candidate = build_candidate(
            current,
            compile_firewall(new).ipv4,
            allow_openvpn=True,
        )
        diff = firewall_candidate_diff(candidate)

        self.assertEqual(diff.total_changes, 2)
        self.assertEqual(
            [item.operation for item in diff.entries],
            ["remove", "add"],
        )
        self.assertIn("--dport 22", diff.entries[0].value)
        self.assertIn("--dport 443", diff.entries[1].value)

    def test_exact_diff_no_change_is_empty(self):
        cfg = FirewallConfig(rules=(
            FirewallRule(
                "c" * 32,
                "standard",
                True,
                "https",
                direction="input",
                action="allow",
                protocol="tcp",
                dst_ports="443",
            ),
        ))
        compiled = compile_firewall(cfg)
        current = build_candidate(
            before_rules(),
            compiled.ipv4,
            allow_openvpn=True,
        ).content
        candidate = build_candidate(
            current,
            compiled.ipv4,
            allow_openvpn=True,
        )

        diff = firewall_candidate_diff(candidate)
        self.assertEqual(diff.total_changes, 0)
        self.assertEqual(diff.entries, ())


if __name__ == "__main__":
    unittest.main()
