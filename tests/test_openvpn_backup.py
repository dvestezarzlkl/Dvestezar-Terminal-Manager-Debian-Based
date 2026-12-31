from __future__ import annotations

import json
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

from libs.app.menus.app_46_openvpn_manager import backup, client_lifecycle
from tests import test_openvpn_provision as fixtures


@unittest.skipUnless(shutil.which("7z"), "requires 7z")
class InstanceBackupTest(unittest.TestCase):
    def setUp(self) -> None:
        x = self.x = fixtures.WebminClientProvisioningTest()
        x.setUp()
        self.addCleanup(x.doCleanups)
        x.setup_revoke()
        shutil.copyfile(x.authority / "ca.key", x.authority / "server.key")
        destination = x.root.parent / "backups"
        destination.mkdir(mode=0o700)
        self.vault = backup.InstanceBackups(x.unit_name, destination, roots=x.roots, refresh=x.refresh)
        self.password = "synthetic-only-backup"
        self.path = x.issued.inline_profile_path
        self.original = self.path.read_bytes()
        self.archive = self.vault.create(self.password)

    def preview(self) -> backup.Review:
        return self.vault.preview(self.archive, self.password)

    def ledger(self) -> tuple[bytes, ...]:
        x = self.x
        return tuple(path.read_bytes() for path in (x.index, x.serial, x.crl, x.crlnumber))

    def test_roundtrip_preview_confirmation_and_safety_copy(self) -> None:
        x = self.x
        original = self.ledger()
        self.assertFalse(self.preview().changes)
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.archive.parent.stat().st_mode & 0o777, 0o700)
        self.path.unlink()
        ccd = x.ccd / x.cn
        ccd.write_text(ccd.read_text() + "# restore test\n")
        x.server.write_text(x.server.read_text().replace("port 21194", "port 28194") + "# restore test\n")
        review = self.preview()
        self.assertEqual(len(review.changes), 3)
        self.assertNotIn("PRIVATE KEY", repr(review))
        with self.assertRaisesRegex(backup.BackupError, "confirmation"):
            self.vault.restore(review, self.password, "other")
        self.assertFalse(self.path.exists())
        copy = self.vault.restore(review, self.password, x.unit_name)
        self.assertIn(copy, self.vault.archives())
        self.assertIn("before_restore", copy.name)
        self.assertTrue(self.vault.preview(copy, self.password).changes)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("# restore test", ccd.read_text() + x.server.read_text())
        self.assertIn("port 21194", x.server.read_text())
        self.assertEqual(self.ledger(), original)
        with self.assertRaises(backup.BackupError):
            self.vault.delete(copy, "wrong")
        self.vault.delete(copy, copy.name)
        self.assertEqual(self.vault.archives(), [self.archive])

    def test_revoke_after_preview_blocks_apply_even_if_removed(self) -> None:
        x = self.x
        self.path.unlink()
        review = self.preview()
        self.path.write_bytes(self.original)
        with patch.object(client_lifecycle, "management_session") as session:
            management = session.return_value.__enter__.return_value
            management.disconnect.return_value = 1
            management.sessions.return_value = ()
            x.apply_review(x.review(remove=True))
        before = self.ledger()
        for attempt in (self.preview, lambda: self.vault.restore(review, self.password, x.unit_name)):
            with self.assertRaisesRegex(backup.BackupError, "revocation"):
                attempt()
        self.assertEqual(before, self.ledger())
        self.assertFalse(self.path.exists())
        self.assertFalse((x.ccd / x.cn).exists())
        self.assertIn("10.77.0.12", (x.ccd / ".sysapps-removed" / x.cn).read_text())
        self.assertEqual(self.vault.archives(), [self.archive])

    def test_changed_review_wrong_password_receipt_and_tamper(self) -> None:
        with self.assertRaises(RuntimeError):
            self.vault.preview(self.archive, "wrong password")
        self.path.write_bytes(b"v2")
        preview = self.preview()
        self.path.write_bytes(b"v3")
        with self.assertRaisesRegex(backup.BackupError, "changed"):
            self.vault.restore(preview, self.password, self.x.unit_name)
        self.assertEqual(self.path.read_bytes(), b"v3")
        with self.archive.open("ab") as archive:
            archive.write(b"corrupt")
        with self.assertRaisesRegex(backup.BackupError, "integrity"):
            self.preview()

    def test_refuse_lease_change_counter_regression_and_divergent_crl(self) -> None:
        x = self.x
        x.serial.write_text("100C\n")
        with self.assertRaisesRegex(backup.BackupError, "counters"):
            self.preview()
        x.serial.write_text("100B\n")
        (x.ccd / x.cn).write_text("ifconfig-push 10.77.0.30 255.255.255.0\n")
        with self.assertRaisesRegex(backup.BackupError, "reservation"):
            self.preview()
        x.index.write_bytes(x.index.read_bytes().replace(b"V\t", b"R\t", 1))
        with self.assertRaisesRegex(backup.BackupError, "revocation"):
            self.preview()

    def test_recover_missing_bundle_and_decline_untrusted_paths(self) -> None:
        for path in self.path.parent.iterdir():
            path.unlink()
        self.path.parent.rmdir()
        self.vault.restore(self.preview(), self.password, self.x.unit_name)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.path.unlink()
        self.path.symlink_to(self.x.index)
        with self.assertRaises((ValueError, RuntimeError)):
            self.preview()

    def test_wrong_identity_absolute_traversal_hash_duplicate_and_secret_mode(self) -> None:
        state = self.vault._read(self.x.target())
        doc = json.loads(backup._manifest(state, self.x.root))
        for doc1 in (dict(doc, unit="openvpn@other.service"), dict(doc, ca="different"),
                     dict(doc, files=doc["files"]*2)):
            with self.assertRaises(backup.BackupError):
                backup._decode(json.dumps(doc1).encode(), self.x.root, state)
        for key, value in (("name", "../demo"), ("name", "/tmp/bad"), ("sha256", "bad"), ("mode", 0o777)):
            row = dict(doc["files"][0], **{key: value})
            with self.assertRaises(backup.BackupError):
                backup._decode(json.dumps(dict(doc, files=[row])).encode(), self.x.root, state)

    def test_old_profile_does_not_match_renewed_cn_even_inside_new_snapshot(self) -> None:
        x = self.x
        from libs.app.menus.app_46_openvpn_manager import renewal
        with patch.object(renewal, "management_session") as session:
            session.return_value.__enter__.return_value.sessions.return_value = ()
            x.rotate(x.renewal_review())
        with self.assertRaisesRegex(backup.BackupError, "revocation"):
            self.preview()
        correct = self.path.read_bytes()
        self.path.write_bytes(self.original)
        misplaced = self.vault.create(self.password)
        self.path.write_bytes(correct)
        with self.assertRaisesRegex(backup.BackupError, "revocation"):
            self.vault.preview(misplaced, self.password)
        self.assertEqual(self.path.read_bytes(), correct)

    def test_server_only_menu_and_cancel_before_password(self) -> None:
        from libs.JBLibs.helper import setLng
        setLng("cs-CZ")
        from libs.app.menus.app_46_openvpn_manager import backup_menu, menu
        from types import SimpleNamespace
        server = self.x.refresh(self.x.unit_name, self.x.roots)
        from libs.app.menus.app_46_openvpn_manager.inventory import Instance, Role
        client = Instance("openvpn@local.service", True, Role.CLIENT)
        self.assertIn("b", [row.choice for row in menu._instance_report(server).menu if row])
        self.assertNotIn("b", [row.choice for row in menu._instance_report(client).menu if row])
        items = backup_menu._items(self.vault)
        self.assertTrue(items[0].still)
        self.assertEqual(items[1].data, self.archive)
        self.assertEqual(items[-1].choice, "n")
        with patch.object(backup_menu, "InstanceBackups", return_value=self.vault), \
             patch.object(backup_menu, "select", return_value=SimpleNamespace(item=None)), \
             patch.object(backup_menu, "get_pwd") as password:
            result = backup_menu.backup_dialog(self.x.unit_name)
            password.assert_not_called()
            self.assertFalse(result.err)
        with patch.object(backup_menu, "InstanceBackups", return_value=self.vault), \
             patch.object(backup_menu, "select", return_value=SimpleNamespace(item=items[-1])), \
             patch.object(backup_menu, "get_pwd", side_effect=[self.password, "different-password"]):
            result = backup_menu.backup_dialog(self.x.unit_name)
            self.assertEqual(result.err, backup_menu.TXT_VPN_BK_MISMATCH)
        self.assertEqual(self.vault.archives(), [self.archive])

    def test_lock_pending_and_symlinked_destination(self) -> None:
        from libs.app.menus.app_46_openvpn_manager.issuance_files import PendingIssuanceError, issuance_lock
        with issuance_lock(self.x.target().ca), self.assertRaises(PendingIssuanceError):
            self.preview()
        with patch.object(backup, "load_pending", return_value=object()), self.assertRaises(backup.BackupError):
            self.preview()
        linked = self.x.root.parent / "other"
        linked.symlink_to(self.vault.directory.parent.parent)
        with self.assertRaises((ValueError, RuntimeError)):
            backup.InstanceBackups(self.x.unit_name, linked).archives()
        with self.assertRaisesRegex(backup.BackupError, "unsafe"):
            backup.InstanceBackups(self.x.unit_name, self.x.root.parent, roots=self.x.roots)

    def test_safety_copy_must_succeed_and_partial_write_rolls_back(self) -> None:
        ccd = self.x.ccd / self.x.cn
        ccd.write_text(ccd.read_text() + "# newer\n")
        self.path.write_bytes(b"new")
        before = ccd.read_bytes()
        plan = self.preview()
        with patch.object(self.vault, "_save", side_effect=OSError):
            with self.assertRaises(OSError):
                self.vault.restore(plan, self.password, self.x.unit_name)
        self.assertEqual(self.path.read_bytes(), b"new")
        write = backup.ensure_managed_file
        visited: list[Path] = []

        def fail(path: Path, data: bytes, **kwargs: int) -> bool:
            visited.append(path)
            if path == ccd:
                raise OSError("test")
            return write(path, data, **kwargs)

        with patch.object(backup, "ensure_managed_file", side_effect=fail):
            with self.assertRaises(OSError):
                self.vault.restore(plan, self.password, self.x.unit_name)
        self.assertIn(self.path, visited)
        self.assertEqual(self.path.read_bytes(), b"new")
        self.assertEqual(ccd.read_bytes(), before)
