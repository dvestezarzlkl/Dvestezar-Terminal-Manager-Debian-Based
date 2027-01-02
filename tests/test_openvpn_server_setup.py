from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from libs.JBLibs.systemdService import c_service_status
from libs.app.menus.app_46_openvpn_manager import client_provision as clients
from libs.app.menus.app_46_openvpn_manager import inventory, server_setup as setup
from libs.app.menus.app_46_openvpn_manager import server_menu


@unittest.skipUnless(os.name == "posix", "OpenVPN server setup uses POSIX managed files")
class OpenVpnServerSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "openvpn"
        root.mkdir(mode=0o700)
        self.roots = inventory.Roots(root, root / "run", root / "logs", root / "init", ())
        self.draft = setup.ServerDraft("sysapps-test", IPv4Network("10.253.85.0/24"),
                                       "vpn.example.test", IPv4Address("127.0.0.1"), 11945)
        checked = patch.object(setup, "check_server_environment")
        self.environment = checked.start()
        self.addCleanup(checked.stop)

    def refresh(self, unit: str, roots: inventory.Roots) -> inventory.Instance:
        state = c_service_status()
        state.LoadState, state.ActiveState, state.SubState = "loaded", "inactive", "dead"
        state.WorkingDirectory = str(roots.config)
        state.ExecStart = ("{ path=/usr/sbin/openvpn ; argv[]=/usr/sbin/openvpn "
                           "--config sysapps-test.conf ; ignore_errors=no ; }")
        return inventory.inspect_instance(unit, state, roots, datetime.now(timezone.utc))

    def test_new_ca_issues_client_profile_and_ccd_through_existing_backend(self) -> None:
        plan = setup.review_server(self.draft, self.roots)
        config = setup.create_server(plan)
        instance = self.refresh(self.draft.unit, self.roots)
        target = clients.load_target(instance, self.roots)
        self.assertEqual(config, instance.config)
        self.assertEqual(target.host, self.draft.remote)
        self.assertFalse(target.server.default_pool)
        self.assertFalse(target.server.manual_review)
        self.assertTrue(target.server.ccd_exclusive)
        self.assertEqual(inventory.check_ca(target.ca.certificate).health, inventory.CAHealth.VALID)
        ca = x509.load_pem_x509_certificate(target.ca.certificate.read_bytes())
        self.assertEqual(ca.not_valid_after_utc, plan.ca_expires)
        server = x509.load_pem_x509_certificate(target.server.server_certificate.read_bytes())
        server.verify_directly_issued_by(ca)
        self.assertEqual(list(server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value),
                         [ExtendedKeyUsageOID.SERVER_AUTH])
        self.assertEqual(target.ca.private_key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(instance.clients.rows), 0)
        choices = clients.available_addresses(target, self.roots)
        self.assertFalse(choices.accepts(IPv4Address("10.253.85.1")))
        self.assertEqual(choices.examples()[0], IPv4Address("10.253.85.2"))
        draft = clients.ClientDraft("Test client", "sysapps-client", choices.examples()[0], target.host, 365)
        issued = clients.add_client(target, draft, roots=self.roots, refresh=self.refresh)
        self.assertEqual((target.ccd / draft.common_name).read_text(),
                         "ifconfig-push 10.253.85.2 255.255.255.0\n")
        profile = issued.inline_profile_path.read_text()
        self.assertIn("remote vpn.example.test 11945", profile)
        self.assertIn("remote-cert-tls server", profile)
        self.assertIn("<tls-auth>", profile)
        self.assertIn("key-direction 1", profile)
        self.assertNotIn("compress", profile)
        defaults = json.loads((target.clients / ".sysapps-client-defaults.json").read_text())
        self.assertIs(defaults["zip"], False)
        updated = clients.load_target(self.refresh(self.draft.unit, self.roots), self.roots)
        self.assertFalse(clients.available_addresses(updated, self.roots).accepts(draft.address))
        with self.assertRaises(clients.ProvisionError):
            clients.add_client(updated, replace(draft, common_name="different"), roots=self.roots, refresh=self.refresh)

    def test_ca_year_choices_and_config_destinations_are_reviewed_without_writes(self) -> None:
        now = datetime.now(timezone.utc)
        for years in setup.CA_YEARS:
            with self.subTest(years=years):
                plan = setup.review_server(replace(self.draft, ca_years=years), self.roots)
                self.assertEqual(plan.ca_expires.year, now.year + years)
                self.assertFalse(plan.config.exists())
        for draft in (replace(self.draft, ca_years=7), replace(self.draft, port=True),
                      replace(self.draft, name="../existing"), replace(self.draft, name="instance.conf"),
                      replace(self.draft, network=IPv4Network("8.8.8.0/24"))):
            with self.assertRaises(setup.ServerSetupError):
                setup.review_server(draft, self.roots)
        self.assertEqual(list(self.roots.config.iterdir()), [])

    def test_preexisting_ca_is_never_replaced(self) -> None:
        plan = setup.review_server(self.draft, self.roots)
        authority = self.roots.config / "keys" / self.draft.name
        authority.mkdir(parents=True, mode=0o700)
        sentinel = authority / "ca.key"
        sentinel.write_bytes(b"existing")
        with self.assertRaises(setup.ServerSetupError):
            setup.create_server(plan)
        self.assertEqual(sentinel.read_bytes(), b"existing")
        self.assertFalse(plan.config.exists())

    def test_client_issuance_detects_changed_server_ca_binding(self) -> None:
        setup.create_server(setup.review_server(self.draft, self.roots))
        instance = self.refresh(self.draft.unit, self.roots)
        marker = instance.ca_certificate.parent / ".sysapps-authority.json"
        data = json.loads(marker.read_text())
        data["ca_sha256"] = "0" * 64
        marker.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "identity changed"):
            clients.load_target(instance, self.roots)

    def test_late_write_failure_removes_only_new_server_files(self) -> None:
        plan = setup.review_server(self.draft, self.roots)
        original = setup.ensure_managed_file

        def fail_final(path: Path, data: bytes, **kwargs: object) -> bool:
            if path == plan.config:
                raise OSError("test interrupted publication")
            return original(path, data, **kwargs)

        with patch.object(setup, "ensure_managed_file", side_effect=fail_final):
            with self.assertRaisesRegex(OSError, "interrupted"):
                setup.create_server(plan)
        self.assertFalse(plan.config.exists())
        self.assertFalse((self.roots.config / "keys" / self.draft.name).exists())
        self.assertFalse((self.roots.config / "servers" / self.draft.name).exists())

    def test_menu_cancel_preserves_server_and_ca(self) -> None:
        menu = server_menu.ServerCreationMenu()
        with patch.object(server_menu, "review_server", return_value=setup.review_server(self.draft, self.roots)), \
                patch.object(server_menu, "check_server_environment"), \
                patch.object(server_menu, "confirm", return_value=False), \
                patch.object(server_menu, "create_server") as create:
            self.assertFalse(menu._create(None).endMenu)
        create.assert_not_called()
        self.assertFalse((self.roots.config / "keys").exists())
