import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from libs.app import network_lists
from libs.app.menus.app_30_ssh import security_policy as policy


class NetworkListsTests(unittest.TestCase):
    def test_normalizes_and_resolves_named_lists(self):
        cfg = network_lists.from_dict({
            "version": 1,
            "lists": {
                "work": ["192.0.2.10", "2001:db8::1/128"],
                "vpn": ["10.8.0.0/24"],
            },
        })
        self.assertEqual(
            cfg.resolve(("work", "vpn"), ("198.51.100.2",)),
            ("192.0.2.10/32", "2001:db8::1/128", "10.8.0.0/24", "198.51.100.2/32"),
        )

    def test_unknown_reference_fails_closed(self):
        cfg = network_lists.NetworkLists({"work": ("192.0.2.1/32",)})
        with self.assertRaises(network_lists.NetworkListError):
            cfg.resolve(("missing",), ())


class RootPolicyTests(unittest.TestCase):
    def setUp(self):
        self.networks = network_lists.NetworkLists({
            "work": ("192.0.2.10/32",),
            "vpn": ("10.8.0.0/24",),
        })
        self.root_policy = policy.RootSshPolicy(
            enabled=True, source_lists=("work", "vpn"), sources=()
        )

    def _runner(self, args, check=False, timeout=20):
        if args[:3] == ["sshd", "-T", "-C"]:
            addr = args[3].split("addr=", 1)[1]
            allowed = addr.startswith("10.8.0.") or addr == "192.0.2.10"
            permit = "prohibit-password" if allowed else "no"
            stdout = "\n".join([
                f"permitrootlogin {permit}",
                "pubkeyauthentication yes",
                "passwordauthentication no",
                "kbdinteractiveauthentication no",
                "authenticationmethods publickey",
            ])
            return SimpleNamespace(returncode=0, stdout=stdout, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def test_render_has_allowlist_before_root_deny(self):
        with patch.object(policy, "load_network_lists", return_value=self.networks):
            content = policy.render_root_sshd(self.root_policy)
        self.assertLess(
            content.index("Match User root Address"),
            content.index("\nMatch User root\n"),
        )
        self.assertIn("PermitRootLogin prohibit-password", content)
        self.assertIn("AuthenticationMethods publickey", content)
        self.assertIn("PermitRootLogin no", content)

    def test_preflight_requires_current_client_inside_allowlist(self):
        with (
            patch.object(policy, "load_network_lists", return_value=self.networks),
            patch.object(policy, "authorized_key_count", return_value=1),
            patch.object(policy, "fallback_admins", return_value=("dvestezar",)),
        ):
            with self.assertRaisesRegex(policy.RootSshPolicyError, "current SSH client"):
                policy.preflight(
                    self.root_policy,
                    env={"SSH_CONNECTION": "203.0.113.5 40000 10.0.0.2 22"},
                )

    def test_validate_effective_checks_allowed_and_denied(self):
        with patch.object(policy, "load_network_lists", return_value=self.networks):
            policy.validate_effective(self.root_policy, runner=self._runner)

    def test_guarded_apply_writes_candidate_and_requires_ack(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = policy.SshSecurityPaths(
                config=root / "etc" / "ssh_security.json",
                managed_sshd=root / "etc" / "ssh" / "sshd_config.d" / "00-jb.conf",
                backups=root / "backups",
                pending_ack=root / "run" / "pending.json",
            )
            acknowledgements = []
            def acknowledge(token, expires):
                acknowledgements.append((token, expires))
                return True
            with (
                patch.object(policy, "load_network_lists", return_value=self.networks),
                patch.object(policy, "authorized_key_count", return_value=1),
                patch.object(policy, "fallback_admins", return_value=("dvestezar",)),
            ):
                result = policy.apply_root_policy(
                    self.root_policy,
                    acknowledge=acknowledge,
                    paths=paths,
                    runner=self._runner,
                    env={"SSH_CONNECTION": "10.8.0.5 41000 10.0.0.2 22"},
                )
            self.assertEqual(result.status, "APPLIED")
            self.assertEqual(len(acknowledgements), 1)
            self.assertTrue(paths.managed_sshd.is_file())
            self.assertIn("Match User root Address", paths.managed_sshd.read_text())
            self.assertFalse(paths.pending_ack.exists())

    def test_guarded_apply_rolls_back_when_ack_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = policy.SshSecurityPaths(
                config=root / "etc" / "ssh_security.json",
                managed_sshd=root / "etc" / "ssh" / "sshd_config.d" / "00-jb.conf",
                backups=root / "backups",
                pending_ack=root / "run" / "pending.json",
            )
            paths.managed_sshd.parent.mkdir(parents=True)
            paths.managed_sshd.write_text("# previous\n", encoding="utf-8")
            with (
                patch.object(policy, "load_network_lists", return_value=self.networks),
                patch.object(policy, "authorized_key_count", return_value=1),
                patch.object(policy, "fallback_admins", return_value=("dvestezar",)),
            ):
                result = policy.apply_root_policy(
                    self.root_policy,
                    acknowledge=lambda token, expires: False,
                    paths=paths,
                    runner=self._runner,
                    env={"SSH_CONNECTION": "10.8.0.5 41000 10.0.0.2 22"},
                )
            self.assertEqual(result.status, "ROLLED_BACK")
            self.assertEqual(paths.managed_sshd.read_text(encoding="utf-8"), "# previous\n")


if __name__ == "__main__":
    unittest.main()
