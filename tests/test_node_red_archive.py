"""The single-instance Node-RED archive keeps its existing directory layout."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(shutil.which("7z"), "requires 7z")
class NodeRedArchiveTest(unittest.TestCase):
    def test_existing_restore_reader_accepts_shared_archive(self) -> None:
        from libs.app import backup
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "home" / "nodered_demo"
            source.mkdir(parents=True)
            (source / "flows.json").write_text("[]")
            destination = Path(tmp) / "backups"
            destination.mkdir()
            with patch.object(backup, "getBackupDir", return_value=str(destination)), \
                 patch.object(backup, "os", wraps=os) as operating_system:
                operating_system.path.join.side_effect = lambda *p: str(source) if p[0] == "/home" else os.path.join(*p)
                operating_system.path.islink.side_effect = os.path.islink
                self.assertEqual(backup._create_backup(source.name), backup.TX_OK)
                self.assertEqual(backup.checkBackups(source.name), 1)
                archive, = destination.glob("*.7z")
                self.assertIsNone(backup.checkBackupIntegrity(source.name, archive.name))
                self.assertEqual(backup.get_archive_root_dir(str(archive)), source.name)
