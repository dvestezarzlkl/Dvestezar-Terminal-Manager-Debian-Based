from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from libs.app.menus.app_46_openvpn_manager import client_provision as clients
from libs.app.menus.app_46_openvpn_manager import issuance_files, maintenance, maintenance_service, server_setup
from libs.app.menus.app_46_openvpn_manager.webmin_ca import CAError
from tests import test_openvpn_server_setup as fixtures


@unittest.skipUnless(os.name == "posix", "OpenVPN PKI uses POSIX managed files")
class OpenVpnMaintenanceTests(unittest.TestCase):
    setUp = fixtures.OpenVpnServerSetupTests.setUp
    refresh = fixtures.OpenVpnServerSetupTests.refresh

    def target(self):
        return clients.load_target(self.refresh(self.draft.unit, self.roots), self.roots)

    def create(self) -> None:
        server_setup.create_server(server_setup.review_server(self.draft, self.roots))

    def due_server(self) -> None:
        target = self.target()
        path = target.server.server_certificate
        old = x509.load_pem_x509_certificate(path.read_bytes())
        issuer = x509.load_pem_x509_certificate(target.ca.certificate.read_bytes())
        key = serialization.load_pem_private_key(target.ca.private_key.read_bytes(), None)
        builder = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(issuer.subject)
                   .public_key(old.public_key()).serial_number(old.serial_number)
                   .not_valid_before(old.not_valid_before_utc)
                   .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1)))
        for extension in old.extensions:
            builder = builder.add_extension(extension.value, extension.critical)
        cert = builder.sign(key, hashes.SHA256())
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        lines = target.ca.index.read_bytes().splitlines(keepends=True)
        columns = lines[0].split(b"\t")
        columns[1] = cert.not_valid_after_utc.strftime("%y%m%d%H%M%SZ").encode()
        target.ca.index.write_bytes(b"\t".join(columns) + b"".join(lines[1:]))
        binding_path = target.ca.index.parent / ".sysapps-authority.json"
        binding = json.loads(binding_path.read_bytes())
        binding["server_sha256"] = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        binding_path.write_text(json.dumps(binding))

    def test_due_server_uses_same_ca_and_key_and_preserves_client(self) -> None:
        self.create()
        target = self.target()
        draft = clients.ClientDraft("Client", "test-client", clients.available_addresses(target, self.roots).examples()[0], target.host, 365)
        issued = clients.add_client(target, draft, roots=self.roots, refresh=self.refresh)
        self.due_server()
        target = self.target()
        ca = target.ca.certificate.read_bytes(), target.ca.private_key.read_bytes()
        key = target.server.server_key.read_bytes()
        client = issued.inline_profile_path.read_bytes(), (target.ccd / draft.common_name).read_bytes()
        old = x509.load_pem_x509_certificate(target.server.server_certificate.read_bytes())
        crl = target.server.crl.read_bytes()
        result = maintenance.maintain_instance(target.instance, roots=self.roots, refresh=self.refresh)
        renewed = x509.load_pem_x509_certificate(target.server.server_certificate.read_bytes())
        renewed.verify_directly_issued_by(x509.load_pem_x509_certificate(ca[0]))
        self.assertTrue(result.server_renewed)
        self.assertFalse(result.crl_renewed)
        self.assertFalse(result.restarted)
        self.assertNotEqual(old.serial_number, renewed.serial_number)
        self.assertGreater(renewed.not_valid_after_utc, old.not_valid_after_utc + timedelta(days=365))
        self.assertEqual((target.ca.certificate.read_bytes(), target.ca.private_key.read_bytes()), ca)
        self.assertEqual(target.server.server_key.read_bytes(), key)
        self.assertEqual((issued.inline_profile_path.read_bytes(), (target.ccd / draft.common_name).read_bytes()), client)
        self.assertEqual(target.server.crl.read_bytes(), crl)
        self.assertIsNone(issuance_files.load_pending(target.ca))
        checked = self.target()  # Updated public server/CA binding still authenticates.
        self.assertEqual([row.common_name for row in checked.instance.clients.rows], ["test-client"])
        again = maintenance.maintain_instance(self.target().instance, roots=self.roots, refresh=self.refresh)
        self.assertFalse(again.server_renewed)

    def test_expired_crl_keeps_every_revocation_and_ca(self) -> None:
        self.create()
        target = self.target()
        issuer = x509.load_pem_x509_certificate(target.ca.certificate.read_bytes())
        key = serialization.load_pem_private_key(target.ca.private_key.read_bytes(), None)
        now = datetime.now(timezone.utc)
        # A historical revoked client is represented in both the CA index and signed CRL.
        with target.ca.index.open("ab") as stream:
            stream.write(f"R\t{now + timedelta(days=1):%y%m%d%H%M%SZ}\t{now:%y%m%d%H%M%SZ}\t0F\tunknown\t/CN=revoked-client\n".encode())
        revoked = x509.RevokedCertificateBuilder().serial_number(15).revocation_date(now - timedelta(seconds=20)).build()
        crl = (x509.CertificateRevocationListBuilder().issuer_name(issuer.subject)
               .last_update(now - timedelta(seconds=20)).next_update(now - timedelta(seconds=1))
               .add_revoked_certificate(revoked).add_extension(x509.CRLNumber(1), False).sign(key, hashes.SHA256()))
        target.server.crl.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
        index, ca, server = target.ca.index.read_bytes(), target.ca.certificate.read_bytes(), target.server.server_certificate.read_bytes()
        result = maintenance.maintain_instance(self.target().instance, roots=self.roots, refresh=self.refresh)
        fresh = x509.load_pem_x509_crl(target.server.crl.read_bytes())
        self.assertTrue(result.crl_renewed)
        self.assertFalse(result.server_renewed)
        self.assertTrue(fresh.is_signature_valid(issuer.public_key()))
        self.assertEqual({row.serial_number for row in fresh}, {15})
        self.assertGreater(fresh.next_update_utc, now + timedelta(days=7))
        self.assertEqual(target.ca.index.read_bytes(), index)
        self.assertEqual(target.ca.certificate.read_bytes(), ca)
        self.assertEqual(target.server.server_certificate.read_bytes(), server)

    def test_failed_runtime_verification_restores_old_cert_binding_and_index(self) -> None:
        self.create()
        self.due_server()
        target = self.target()
        protected = (target.server.server_certificate, target.ca.index, target.ca.serial_file,
                     target.ca.index.parent / ".sysapps-authority.json")
        before = tuple(path.read_bytes() for path in protected)

        def running(unit, roots):
            return replace(self.refresh(unit, roots), running=True, pid=123)

        restart = Mock(side_effect=[CAError("test runtime verification failed"), None])
        with self.assertRaises(CAError):
            maintenance.maintain_instance(running(self.draft.unit, self.roots), roots=self.roots,
                                          refresh=running, restart=restart)
        self.assertEqual(restart.call_count, 2)
        self.assertEqual(tuple(path.read_bytes() for path in protected), before)
        self.assertIsNone(issuance_files.load_pending(target.ca))
        self.target()

    def test_interrupted_own_server_journal_recovers_before_retry(self) -> None:
        self.create()
        self.due_server()
        target = self.target()
        with patch.object(issuance_files, "_verify_outputs", side_effect=KeyboardInterrupt), \
                patch.object(issuance_files, "_rollback", side_effect=RuntimeError("simulated process loss")):
            with self.assertRaises(RuntimeError):
                maintenance.maintain_instance(target.instance, roots=self.roots, refresh=self.refresh)
        self.assertIsNotNone(issuance_files.load_pending(target.ca))
        result = maintenance.maintain_instance(self.refresh(self.draft.unit, self.roots), roots=self.roots, refresh=self.refresh)
        self.assertTrue(result.server_renewed)
        self.assertIsNone(issuance_files.load_pending(target.ca))
        self.target()

    def test_disabled_policy_and_changed_ca_binding_do_not_renew(self) -> None:
        self.create()
        self.due_server()
        target = self.target()
        maintenance.configure_maintenance(target, False)
        before = target.server.server_certificate.read_bytes()
        result = maintenance.maintain_instance(target.instance, roots=self.roots, refresh=self.refresh)
        self.assertFalse(result.server_renewed)
        self.assertEqual(target.server.server_certificate.read_bytes(), before)
        marker = target.ca.index.parent / ".sysapps-authority.json"
        value = json.loads(marker.read_bytes())
        value["ca_sha256"] = "0" * 64
        marker.write_text(json.dumps(value))
        with self.assertRaises(CAError):
            maintenance.maintain_instance(target.instance, roots=self.roots, refresh=self.refresh)
        self.assertEqual(target.server.server_certificate.read_bytes(), before)

    def test_timer_has_offline_hourly_due_check_and_refuses_unmanaged_units(self) -> None:
        service, timer = maintenance_service.unit_contents(self.roots.config)
        self.assertIn("--openvpn-maintain", service)
        self.assertIn("OnCalendar=hourly", timer)
        self.assertIn("Persistent=true", timer)
        with self.assertRaises(ValueError):
            maintenance_service.unit_contents(Path('/tmp/bad"unit'))
        units = self.roots.config / "units"
        units.mkdir()
        path = units / (maintenance_service.UNIT + ".service")
        path.write_text("unmanaged\n")
        if os.geteuid() == 0:
            with self.assertRaises(ValueError):
                maintenance_service.ensure_maintenance_timer(root=self.roots.config, unit_dir=units)
            self.assertEqual(path.read_text(), "unmanaged\n")

    def test_restart_uses_shared_template_instance_constructor(self) -> None:
        with patch.object(maintenance, "c_service") as service:
            service.return_value.restart.return_value = True
            service.return_value.running.return_value = True
            maintenance.restart_instance(self.draft.unit)
            service.assert_called_once_with("openvpn", "sysapps-test")

    @unittest.skipUnless(shutil.which("systemd-analyze"), "real systemd unit parser")
    def test_real_systemd_parser_accepts_units_and_rejects_quoted_working_directory(self) -> None:
        runner = self.roots.config / "run.sh"
        runner.write_text("#!/bin/sh\nexit 0\n")
        runner.chmod(0o755)
        maintenance_service.verify_unit_files(self.roots.config)
        service, timer = maintenance_service.unit_contents(self.roots.config)
        invalid = service.replace(f"WorkingDirectory={self.roots.config}\n", f'WorkingDirectory="{self.roots.config}"\n')
        with patch.object(maintenance_service, "unit_contents", return_value=(invalid, timer)):
            with self.assertRaises(RuntimeError):
                maintenance_service.verify_unit_files(self.roots.config)

    def test_backup_captures_catalogue_but_protects_renewal_approval_and_binding(self) -> None:
        from libs.app.menus.app_46_openvpn_manager import backup, routes
        self.create()
        target = self.target()
        entry = routes.CCDRoute("office", self.draft.network.__class__("192.168.77.0/24"))
        routes.save_catalogue(target, routes.load_catalogue(target), (entry,))
        state = backup._snapshot(target, self.roots)
        catalogue = target.ccd.parent / ".sysapps-ccd-routes.json"
        self.assertIn(catalogue, state.files)
        self.assertIn(catalogue, state.eligible)
        self.assertIn(target.ca.index.parent / ".sysapps-authority.json", state.protected)
        self.assertIn(target.ca.index.parent / maintenance.POLICY_FILE, state.protected)
