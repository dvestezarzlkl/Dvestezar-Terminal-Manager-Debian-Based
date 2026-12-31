from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from libs.JBLibs.systemdService import c_service_status
from libs.app.menus.app_46_openvpn_manager import client_provision as provision
from libs.app.menus.app_46_openvpn_manager import client_lifecycle as lifecycle
from libs.app.menus.app_46_openvpn_manager import inventory, issuance_files, profile_mail, renewal, revocation
from libs.app.menus.app_46_openvpn_manager.management import ManagementError


class WebminClientProvisioningTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root = base / "openvpn"
        self.roots = inventory.Roots(self.root, base / "run", base / "logs", base / "init", ())
        self.authority = self.root / "keys/demo"
        self.index = self.authority / "index.txt"
        self.serial = self.authority / "demo-custom-serial"
        self.ccd = self.root / "servers/demo/ccd"
        self.status = self.root / "servers/demo/status.log"
        self.unit_name = "openvpn@demo.service"
        (self.authority / "issued").mkdir(parents=True)
        self.ccd.mkdir(parents=True)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "CZ"),
                             x509.NameAttribute(NameOID.COMMON_NAME, "Disposable demo CA")])
        now = datetime.now(timezone.utc)
        self.issuer = (
            x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(512).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=3700))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )
        ca_path = self.authority / "ca.crt"
        ca_path.write_bytes(self.issuer.public_bytes(serialization.Encoding.PEM))
        key_path = self.authority / "ca.key"
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                               serialization.NoEncryption()))
        key_path.chmod(0o600)
        self.before_index = b"V\t400101000000Z\t\t01\tunknown\t/CN=existing\n"
        self.index.write_bytes(self.before_index)
        self.serial.write_bytes(b"100A\n")
        self.before_serial = self.serial.read_bytes()
        (self.authority / "index.txt.attr").write_text("unique_subject = yes\n", encoding="ascii")
        (self.root / "openvpn-ssl-demo.cnf").write_text(
            "[ ca ]\ndefault_ca = ca_local\n[ ca_local ]\ndir = $ENV::KEY_DIR\n"
            "certificate = $dir/ca.crt\nprivate_key = $dir/ca.key\ndatabase = $dir/index.txt\n"
            "serial = $dir/demo-custom-serial\nnew_certs_dir = $dir/issued\n"
            "policy = existing_policy\ndefault_md = sha256\nunique_subject = yes\n"
            "[ existing_policy ]\ncountryName = match\ncommonName = supplied\n",
            encoding="ascii",
        )
        self.server = self.root / "demo.conf"
        self.server.write_text(
            "server 10.77.0.0 255.255.255.0\ntopology subnet\ndev tun0\nproto udp4\nport 21194\n"
            "ccd-exclusive\nclient-config-dir servers/demo/ccd\nca keys/demo/ca.crt\n"
            "ifconfig-pool-persist ip_clients_list.txt\nstatus servers/demo/status.log 60\nstatus-version 3\n",
            encoding="ascii",
        )
        (self.root / "ip_clients_list.txt").write_text("reserved-site,10.77.0.13\n", encoding="ascii")
        (self.ccd / "existing").write_text("ifconfig-push 10.77.0.11 255.255.255.0\n", encoding="ascii")
        self.status.write_text(
            "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\n"
            "CLIENT_LIST\texisting\t127.0.0.1:1234\t10.77.0.11\nEND\n",
            encoding="ascii",
        )
        self.draft = provision.ClientDraft(
            "Pobočka Brno", "pobocka-brno", IPv4Address("10.77.0.12"), "vpn.example.test", 365,
            "Brno", "Testovací terminál",
        )

    def refresh(self, name: str, roots: inventory.Roots) -> inventory.Instance:
        status = c_service_status()
        status.MainPID = 1313
        status.LoadState, status.ActiveState, status.SubState = "loaded", "active", "running"
        status.WorkingDirectory = str(self.root)
        status.ExecStart = "{ path=/usr/sbin/openvpn ; argv[]=/usr/sbin/openvpn --config demo.conf ; ignore_errors=no ; }"
        return inventory.inspect_instance(name, status, roots, datetime.now(timezone.utc))

    def target(self) -> provision.Target:
        return provision.load_target(self.refresh(self.unit_name, self.roots), self.roots,
                                     configured_host="vpn.example.test")

    def test_builds_webmin_certificate_and_both_profiles_with_a_fixed_address(self) -> None:
        target = self.target()
        self.assertEqual(target.ca.serial_file, self.serial)
        self.assertEqual(target.server.port, 21194)
        self.assertEqual(provision.suggested_cn(self.draft.name), self.draft.common_name)
        result = provision.add_client(target, self.draft, roots=self.roots, refresh=self.refresh)
        certificate = x509.load_pem_x509_certificate((self.authority / "pobocka-brno.crt").read_bytes())
        certificate.verify_directly_issued_by(self.issuer)
        self.assertEqual(certificate.serial_number, 0x100A)
        self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        self.assertEqual(self.serial.read_text(), "100B\n")
        self.assertTrue(self.index.read_bytes().startswith(self.before_index))
        self.assertTrue((self.authority / "issued/100A.pem").is_file())
        self.assertEqual((self.ccd / "pobocka-brno").read_text(), "ifconfig-push 10.77.0.12 255.255.255.0\n")
        self.assertIn("remote vpn.example.test 21194", result.profile_path.read_text())
        self.assertIn("key pobocka-brno.key", result.profile_path.read_text())
        self.assertIn("<key>", result.inline_profile_path.read_text())
        self.assertEqual(result.inline_profile_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result.profile_path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(list(self.root.rglob("*.zip")), [])
        self.assertFalse(issuance_files.pending_path(target.ca).exists())
        self.assertEqual(provision.client_metadata(self.refresh(self.unit_name, self.roots), "pobocka-brno", self.roots),
                         ("Pobočka Brno", "Brno", "Testovací terminál"))
        defaults = json.loads((result.profile_path.parent.parent / ".sysapps-client-defaults.json").read_text())
        self.assertEqual(defaults, {"version": 1, "server_host": "vpn.example.test", "zip": False})

    def test_blocks_ccd_status_and_persisted_addresses_and_incomplete_status(self) -> None:
        target = self.target()
        for address in ("10.77.0.11", "10.77.0.13", "10.77.0.1", "198.51.100.1"):
            with self.subTest(address=address), self.assertRaises(provision.ProvisionError):
                provision.add_client(target, replace(self.draft, address=IPv4Address(address)),
                                     roots=self.roots, refresh=self.refresh)
        self.assertEqual(self.index.read_bytes(), self.before_index)
        os.utime(self.status, (1, 1))
        with self.assertRaisesRegex(provision.ProvisionError, "fresh OpenVPN status"):
            self.target()

    def test_checks_address_again_after_signing_before_first_write(self) -> None:
        original = provision.issue_staged

        def sign_with_race(*args: object, **kwargs: object) -> provision.IssuedClient:
            result = original(*args, **kwargs)
            (self.ccd / "another").write_text("ifconfig-push 10.77.0.12 255.255.255.0\n", encoding="ascii")
            return result

        with patch.object(provision, "issue_staged", side_effect=sign_with_race):
            with self.assertRaises(provision.ProvisionError):
                provision.add_client(self.target(), self.draft, roots=self.roots, refresh=self.refresh)
        self.assertEqual(self.index.read_bytes(), self.before_index)
        self.assertEqual(self.serial.read_bytes(), self.before_serial)
        self.assertFalse((self.authority / "pobocka-brno.key").exists())

    def test_rolls_back_ca_profile_and_ccd_when_late_publish_fails(self) -> None:
        target = self.target()
        original_write = issuance_files._write

        def fail_on_ccd(change: issuance_files.Change) -> None:
            if change.before.path == self.ccd / "pobocka-brno":
                raise OSError("test interruption")
            original_write(change)

        with patch.object(issuance_files, "_write", side_effect=fail_on_ccd):
            with self.assertRaisesRegex(OSError, "test interruption"):
                provision.add_client(target, self.draft, roots=self.roots, refresh=self.refresh)
        self.assertEqual(self.index.read_bytes(), self.before_index)
        self.assertEqual(self.serial.read_bytes(), self.before_serial)
        self.assertEqual(list((self.authority / "issued").iterdir()), [])
        self.assertFalse((self.ccd / "pobocka-brno").exists())
        self.assertFalse(target.clients_root.exists())
        self.assertFalse(issuance_files.pending_path(target.ca).exists())

    def test_explicit_recovery_refuses_wrong_common_name(self) -> None:
        target = self.target()
        path = self.ccd / "pobocka-brno"
        change = issuance_files.Change(issuance_files.snapshot_output(path), 0o644, b"synthetic fixture\n")
        pending = issuance_files.PendingIssuance(self.unit_name, "pobocka-brno", "100A.pem", (change.recovery(),))
        marker = issuance_files.pending_path(target.ca)
        marker.write_bytes(issuance_files._serialize(pending))
        marker.chmod(0o600)
        issuance_files._write(change)
        with self.assertRaises(issuance_files.PendingIssuanceError):
            provision.recover_client(target, pending, "Pobocka-brno")
        self.assertTrue(path.exists())
        self.assertTrue(marker.exists())
        provision.recover_client(target, pending, "pobocka-brno")
        self.assertFalse(path.exists())
        self.assertFalse(marker.exists())

    def setup_revoke(self) -> None:
        key = serialization.load_pem_private_key((self.authority / "ca.key").read_bytes(), password=None)
        now = datetime.now(timezone.utc)
        self.crl = self.authority / "crl.pem"
        self.crl.write_bytes(
            x509.CertificateRevocationListBuilder().issuer_name(self.issuer.subject)
            .last_update(now - timedelta(hours=1)).next_update(now + timedelta(days=7))
            .add_extension(x509.CRLNumber(1024), critical=False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
        )
        self.crlnumber = self.authority / "crlnumber"
        self.crlnumber.write_text("0401\n", encoding="ascii")
        ca_config = self.root / "openvpn-ssl-demo.cnf"
        ca_config.write_text(ca_config.read_text().replace("serial = $dir/demo-custom-serial",
                             "serial = $dir/demo-custom-serial\ncrlnumber = $dir/crlnumber\ndefault_crl_days = 7"))
        (self.authority / "server.crt").write_bytes(
            x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server")]))
            .issuer_name(self.issuer.subject).serial_number(600).public_key(key.public_key())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=14))
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
        )
        with self.server.open("a") as server:
            server.write("cert keys/demo/server.crt\nkey keys/demo/server.key\n")
            server.write("management servers/demo/management.sock unix\ncrl-verify keys/demo/crl.pem\n")
        self.issued = provision.add_client(self.target(), self.draft, roots=self.roots, refresh=self.refresh)
        self.cn = self.draft.common_name
        self.client_key = self.authority / f"{self.cn}.key"

    def review(self, *, remove: bool = False) -> lifecycle.Review:
        instance = self.refresh(self.unit_name, self.roots)
        client = next(c for c in instance.clients.rows if c.common_name == self.cn)
        return lifecycle.review_client(instance, client, remove=remove, roots=self.roots)

    def apply_review(self, review: lifecycle.Review) -> lifecycle.Result:
        return lifecycle.revoke_client(review, self.cn, roots=self.roots, refresh=self.refresh)

    def test_exact_cn_and_unchanged_review_before_any_mutation(self) -> None:
        self.setup_revoke()
        before = self.index.read_bytes(), self.crl.read_bytes(), self.crlnumber.read_bytes()
        with patch.object(lifecycle, "management_session") as session:
            for remove in (False, True):
                review = self.review(remove=remove)
                with self.assertRaises(lifecycle.ClientChanged):
                    lifecycle.revoke_client(review, self.cn.upper(), roots=self.roots, refresh=self.refresh)
            self.issued.profile_path.write_text("foreign change")
            with self.assertRaises(lifecycle.ClientChanged):
                self.apply_review(review)
            session.assert_not_called()
        self.assertEqual(before, (self.index.read_bytes(), self.crl.read_bytes(), self.crlnumber.read_bytes()))

    def test_revoke_then_remove_and_reserve_ip(self) -> None:
        self.setup_revoke()
        with patch.object(lifecycle, "management_session") as session:
            management = session.return_value.__enter__.return_value
            management.disconnect.return_value = 1
            management.sessions.return_value = ()
            result = self.apply_review(self.review())
            management.disconnect.assert_called_once_with(self.cn)
            self.assertEqual(result.disconnected, 1)
            self.assertTrue(self.issued.profile_path.exists())
            self.assertTrue(self.client_key.exists())
            crl = x509.load_pem_x509_crl(self.crl.read_bytes())
            self.assertTrue(crl.is_signature_valid(self.issuer.public_key()))
            self.assertEqual([r.serial_number for r in crl], [0x100A])
            self.assertEqual(self.crlnumber.read_text(), "0402\n")
            self.assertTrue(self.index.read_bytes().startswith(self.before_index + b"R\t"))
            self.assertTrue(self.apply_review(self.review(remove=True)).removed)
        self.assertFalse(self.client_key.exists())
        self.assertFalse(self.issued.profile_path.parent.exists())
        self.assertFalse((self.ccd / self.cn).exists())
        self.assertTrue((self.authority / "issued/100A.pem").exists())
        self.assertTrue((self.ccd / ".sysapps-removed" / self.cn).is_file())
        self.assertFalse(provision.available_addresses(self.target(), self.roots).accepts(self.draft.address))
        self.assertEqual(self.crlnumber.read_text(), "0402\n")
        self.assertEqual(self.serial.read_bytes(), b"100B\n")
        self.assertTrue((self.ccd / "existing").exists())

    def test_unsafe_cleanup_and_unverified_management_preserve_client(self) -> None:
        self.setup_revoke()
        unknown = self.issued.profile_path.parent / "other-user"
        unknown.write_text("must remain")
        with self.assertRaises(lifecycle.RemovalConflict):
            self.review(remove=True)
        with self.assertRaises(ManagementError):
            self.apply_review(self.review())
        self.assertEqual(unknown.read_text(), "must remain")
        self.assertEqual(self.crlnumber.read_text(), "0401\n")
        self.assertTrue(self.client_key.exists())

    def test_disconnect_failure_never_unrevokes_and_retry_finishes_removal(self) -> None:
        self.setup_revoke()
        with patch.object(lifecycle, "management_session") as session:
            management = session.return_value.__enter__.return_value
            management.sessions.return_value = ()
            management.disconnect.side_effect = ManagementError
            with self.assertRaises(lifecycle.IncompleteRevocation):
                self.apply_review(self.review(remove=True))
            self.assertTrue(self.client_key.exists())
            self.assertTrue(self.index.read_bytes().startswith(self.before_index + b"R\t"))
            before = self.crl.read_bytes()
            management.disconnect.side_effect = None
            self.apply_review(self.review(remove=True))
            self.assertEqual(self.crl.read_bytes(), before)
            self.assertFalse(self.client_key.exists())

    def renewal_review(self) -> lifecycle.Review:
        instance = self.refresh(self.unit_name, self.roots)
        client = next(c for c in instance.clients.rows if c.common_name == self.cn)
        return lifecycle.review_client(instance, client, remove=False, roots=self.roots, renewing=True)

    def rotate(self, review: lifecycle.Review) -> provision.IssuanceResult:
        return renewal.renew_client(review, replace(self.draft, validity_days=730), self.cn,
                                    roots=self.roots, refresh=self.refresh)

    def test_renew_preserves_ccd_routes_history_metadata_and_unrelated_clients(self) -> None:
        self.setup_revoke()
        path = self.ccd / self.cn
        path.write_bytes(path.read_bytes() + b"# site\niroute 192.0.2.0 255.255.255.0\npush \"route 192.0.2.0 255.255.255.0\"\n")
        before = (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
        old_key = self.client_key.read_bytes()
        defaults = self.issued.profile_path.parent.parent / ".sysapps-client-defaults.json"
        defaults.write_bytes(defaults.read_bytes().replace(b"vpn.example.test", b"other.example.test"))
        with patch.object(renewal, "management_session") as session:
            control = session.return_value.__enter__.return_value
            control.sessions.return_value = ()
            result = self.rotate(self.renewal_review())
            control.disconnect.assert_called_once_with(self.cn)
            self.assertEqual(result.serial, "100B")
            self.assertNotEqual(old_key, self.client_key.read_bytes())
            self.assertEqual(result.client, renewal.existing_profile(self.target(), self.renewal_review().client))
            self.assertIn(b"remote vpn.example.test", result.inline_profile_path.read_bytes())
            self.assertIn(b"other.example.test", defaults.read_bytes())
            self.assertEqual(self.rotate(self.renewal_review()).serial, "100C")
            self.assertEqual([r.serial_number for r in x509.load_pem_x509_crl(self.crl.read_bytes())], [0x100A, 0x100B])
            self.assertTrue(self.index.read_bytes().startswith(self.before_index))
            self.assertEqual(self.serial.read_bytes(), b"100D\n")
            self.assertEqual(self.crlnumber.read_bytes(), b"0403\n")
            self.assertEqual(before, (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns))
            self.assertTrue((self.authority / "issued/100A.pem").exists())
            self.assertFalse(issuance_files.pending_path(self.target().ca).exists())

    def test_renew_wrong_cn_conflict_race_and_revoked_are_rejected(self) -> None:
        self.setup_revoke()
        review = self.renewal_review()
        with self.assertRaises(lifecycle.ClientChanged):
            renewal.renew_client(review, self.draft, self.cn.upper(), roots=self.roots, refresh=self.refresh)
        (self.ccd / "collision").write_bytes((self.ccd / self.cn).read_bytes())
        with self.assertRaises(lifecycle.ClientChanged):
            self.rotate(review)
        (self.ccd / "collision").unlink()
        with patch.object(renewal, "management_session") as session:
            control = session.return_value.__enter__.return_value
            control.sessions.return_value = ()
            sign = renewal.issue_staged

            def mutate(*args: object, **kwargs: object) -> provision.IssuedClient:
                result = sign(*args, **kwargs)
                with (self.ccd / self.cn).open("ab") as stream:
                    stream.write(b"# operator change\n")
                return result

            with patch.object(renewal, "issue_staged", side_effect=mutate), self.assertRaises(lifecycle.ClientChanged):
                self.rotate(review)
            control.disconnect.assert_not_called()
        self.assertEqual(self.serial.read_bytes(), b"100B\n")
        with patch.object(lifecycle, "management_session") as session:
            session.return_value.__enter__.return_value.sessions.return_value = ()
            self.apply_review(self.review())
        with self.assertRaises(lifecycle.ClientChanged):
            self.rotate(self.renewal_review())

    def test_renew_failure_before_crl_restores_entire_bundle_then_after_crl_only_finishes(self) -> None:
        self.setup_revoke()
        paths = (self.index, self.crl, self.crlnumber, self.serial, self.client_key, self.issued.inline_profile_path)
        before = [p.read_bytes() for p in paths]
        original = issuance_files._write

        def fail_crl(change: issuance_files.Change) -> None:
            if change.before.path == self.crl:
                raise OSError("test interrupted publication")
            original(change)

        with patch.object(renewal, "management_session") as session:
            control = session.return_value.__enter__.return_value
            control.sessions.return_value = ()
            with patch.object(issuance_files, "_write", side_effect=fail_crl), self.assertRaises(OSError):
                self.rotate(self.renewal_review())
            self.assertTrue(before == [p.read_bytes() for p in paths])
            self.assertFalse((self.authority / "issued/100B.pem").exists())
            control.disconnect.assert_not_called()
            control.disconnect.side_effect = ManagementError
            with self.assertRaises(issuance_files.PendingIssuanceError):
                self.rotate(self.renewal_review())
            self.assertEqual(self.serial.read_bytes(), b"100C\n")
            pending = issuance_files.load_pending(self.target().ca)
            self.assertTrue(pending.renewal)
            with self.assertRaises(issuance_files.PendingIssuanceError):
                renewal.recover_renewal(self.target(), pending, "wrong", self.roots)
            control.disconnect.side_effect = None
            self.assertTrue(renewal.recover_renewal(self.target(), pending, self.cn, self.roots))
            self.assertEqual([r.serial_number for r in x509.load_pem_x509_crl(self.crl.read_bytes())], [0x100A])
            self.assertIsNone(issuance_files.load_pending(self.target().ca))

    def test_only_confirmed_current_inline_profile_is_emailed(self) -> None:
        self.setup_revoke()
        review = self.review()
        instance, client = review.target.instance, review.client
        with patch.object(profile_mail.mail_hlp, "send_mail", return_value=(True, None)) as smtp:
            for bad in ("", "a@example.test,b@example.test", "a@example.test\nBcc: other@example.test"):
                with self.assertRaises(lifecycle.ClientChanged):
                    profile_mail.preview_delivery(instance, client, bad, roots=self.roots)
            preview = profile_mail.preview_delivery(instance, client, "vpn@example.test", roots=self.roots)
            self.assertNotIn("PRIVATE KEY", repr(preview))
            smtp.assert_not_called()
            self.assertTrue(profile_mail.send_profile(preview, "test", "body", roots=self.roots, refresh=self.refresh))
            self.assertEqual(smtp.call_args.args, (["vpn@example.test"], "test", "body"))
            attachment, = smtp.call_args.kwargs["attachments"]
            self.assertEqual(attachment.filename, self.cn + "-inline.ovpn")
            self.assertTrue(attachment.read_bytes() == self.issued.inline_profile_path.read_bytes())
            self.issued.inline_profile_path.write_text("changed")
            with self.assertRaises(lifecycle.ClientChanged):
                profile_mail.send_profile(preview, "test", "body", roots=self.roots, refresh=self.refresh)
            smtp.assert_called_once()

    def test_renew_expired_webmin_without_sysapps_profile(self) -> None:
        self.setup_revoke()
        now = datetime.now(timezone.utc)
        path = self.authority / f"{self.cn}.crt"
        active = x509.load_pem_x509_certificate(path.read_bytes())
        key = serialization.load_pem_private_key((self.authority / "ca.key").read_bytes(), password=None)
        expired = (x509.CertificateBuilder().subject_name(active.subject).issuer_name(active.issuer)
                   .serial_number(active.serial_number).public_key(active.public_key())
                   .not_valid_before(now - timedelta(days=366)).not_valid_after(now - timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                   .sign(key, hashes.SHA256()))
        for file in (path, self.authority / "issued/100A.pem"):
            file.write_bytes(expired.public_bytes(serialization.Encoding.PEM))
        entry = self.index.read_bytes().splitlines()[-1].split(b"\t")
        entry[:2] = [b"E", expired.not_valid_after_utc.strftime("%y%m%d%H%M%SZ").encode("ascii")]
        self.index.write_bytes(self.before_index + b"\t".join(entry) + b"\n")
        bundle = self.issued.profile_path.parent
        for file in bundle.iterdir():
            file.unlink()
        bundle.rmdir()
        review = self.renewal_review()
        previous = renewal.existing_profile(review.target, review.client)
        self.assertEqual(previous.address, self.draft.address)
        with patch.object(renewal, "management_session") as session:
            session.return_value.__enter__.return_value.sessions.return_value = ()
            result = renewal.renew_client(review, previous, self.cn, roots=self.roots, refresh=self.refresh)
        self.assertEqual(result.serial, "100B")
        self.assertTrue(result.inline_profile_path.is_file())
        self.assertEqual([r.serial_number for r in x509.load_pem_x509_crl(self.crl.read_bytes())], [0x100A])

    def test_menu_renew_and_mail_choices_confirmation_and_cancel(self) -> None:
        from types import SimpleNamespace
        from libs.app.menus.app_46_openvpn_manager import menu as ui, provision_menu as dialogs
        self.setup_revoke()
        review = self.review()
        instance, client = review.target.instance, review.client
        report = ui._client_report(client, instance, True)
        actions = {i.choice: i for i in report.menu if i and i.choice}
        self.assertTrue({"u", "m", "r", "d"}.issubset(actions))
        with patch.object(dialogs, "review_client", return_value=self.renewal_review()), \
                patch.object(dialogs, "get_input", return_value=None), patch.object(dialogs, "renew_client") as apply:
            actions["u"].onSelect(actions["u"])
            apply.assert_not_called()
        for choice, expected, accepted in (("a", "admin@example.test", True), ("m", "vpn@example.test", True),
                                           ("m", "vpn@example.test", False)):
            selected = SimpleNamespace(item=SimpleNamespace(choice=choice))
            with patch.object(dialogs.mail_hlp, "isConfigured", return_value=True), \
                    patch.object(dialogs.mail_hlp, "get_fallback_admin_mail", return_value="admin@example.test"), \
                    patch.object(dialogs, "select", return_value=selected), \
                    patch.object(dialogs, "get_input", return_value="vpn@example.test"), \
                    patch.object(dialogs, "preview_delivery", side_effect=lambda *a, **k:
                                 profile_mail.preview_delivery(*a, roots=self.roots, **k)), \
                    patch.object(dialogs, "confirm", return_value=accepted) as confirm, \
                    patch.object(dialogs, "send_profile", return_value=True) as send:
                actions["m"].onSelect(actions["m"])
                self.assertIn(expected, confirm.call_args.args[0])
                self.assertIn(self.cn, confirm.call_args.args[0])
                self.assertNotIn("PRIVATE KEY", confirm.call_args.args[0])
                if accepted:
                    self.assertEqual(send.call_args.args[0].recipient, expected)
                else:
                    send.assert_not_called()

    def test_mail_preview_cannot_outlive_a_rotation_or_revoke(self) -> None:
        self.setup_revoke()
        review = self.review()
        preview = profile_mail.preview_delivery(review.target.instance, review.client, "a@example.test", roots=self.roots)
        with patch.object(profile_mail.mail_hlp, "send_mail") as smtp:
            with patch.object(renewal, "management_session") as session:
                session.return_value.__enter__.return_value.sessions.return_value = ()
                self.rotate(self.renewal_review())
            with self.assertRaises(lifecycle.ClientChanged):
                profile_mail.send_profile(preview, "test", "body", roots=self.roots, refresh=self.refresh)
            with patch.object(lifecycle, "management_session") as session:
                session.return_value.__enter__.return_value.sessions.return_value = ()
                self.apply_review(self.review())
            revoked = self.review()
            with self.assertRaises(lifecycle.ClientChanged):
                profile_mail.preview_delivery(revoked.target.instance, revoked.client, "a@example.test", roots=self.roots)
            smtp.assert_not_called()

    def test_interruption_after_crl_publish_keeps_ban_and_can_reconcile(self) -> None:
        self.setup_revoke()
        original = revocation.ensure_managed_file

        def fail_index(path: Path, data: bytes, **kwargs: int) -> None:
            if path == self.index:
                raise OSError("test interruption after publishing CRL")
            original(path, data, **kwargs)

        with patch.object(lifecycle, "management_session") as session:
            management = session.return_value.__enter__.return_value
            management.sessions.return_value = ()
            with patch.object(revocation, "ensure_managed_file", side_effect=fail_index):
                with self.assertRaises(lifecycle.IncompleteRevocation):
                    self.apply_review(self.review(remove=True))
            management.disconnect.assert_called_once_with(self.cn)
            self.assertTrue(self.client_key.exists())
            self.assertEqual([r.serial_number for r in x509.load_pem_x509_crl(self.crl.read_bytes())], [0x100A])
            self.apply_review(self.review(remove=True))
            self.assertTrue(self.index.read_bytes().startswith(self.before_index + b"R\t"))
            self.assertFalse(self.client_key.exists())
