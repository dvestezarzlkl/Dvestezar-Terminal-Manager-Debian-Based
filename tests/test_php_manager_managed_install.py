"""Both CI download formats must produce exactly the same authenticated payload."""

from dataclasses import replace
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile


@unittest.skipUnless(os.name == "posix", "Managed PHP installation needs Linux")
class ManagedArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        from libs.app.php_manager import managed_install as installer

        self.installer = installer
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.raw = self.root / "php-8.2.37-cli-fpm.tar.gz"
        self.raw.write_bytes(b"checked tar payload")
        self.archive = self.root / "build.zip"
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.write(self.raw, f"build.abc/{self.raw.name}")
        artifact = replace(
            installer._ARTIFACTS["24.04"],
            size=self.raw.stat().st_size, sha256=hashlib.sha256(self.raw.read_bytes()).hexdigest(),
            zip_size=self.archive.stat().st_size, zip_sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        )
        self.plan = installer.ManagedInstallPlan(
            installer.managed_php("8.2.37"), artifact, installer.source_build_profiles()[0],
        )

    def test_zip_and_raw_share_one_staged_tar(self) -> None:
        for path in (self.archive, self.raw):
            target = io.BytesIO()
            self.installer.verify_managed_artifact(self.plan, path, target)
            self.assertEqual(target.getvalue(), self.raw.read_bytes())
        self.assertFalse((self.root / "build.abc").exists())

    def test_reject_modified_outer_before_parsing_and_verify_inner_independently(self) -> None:
        error = self.installer.ManagedInstallError
        wrong = replace(self.plan, artifact=replace(self.plan.artifact, sha256="0" * 64))
        with self.assertRaisesRegex(error, "artifact_digest"):
            self.installer.verify_managed_artifact(wrong, self.archive)
        with self.archive.open("r+b") as output:
            output.write(b"BAD")
        with patch.object(zipfile, "ZipFile") as reader, self.assertRaisesRegex(error, "artifact_digest"):
            self.installer.verify_managed_artifact(self.plan, self.archive)
        reader.assert_not_called()

    def test_reject_unexpected_members_even_in_pinned_zip(self) -> None:
        with zipfile.ZipFile(self.archive, "a") as bundle:
            bundle.writestr("../other", b"unexpected")
        artifact = replace(
            self.plan.artifact, zip_size=self.archive.stat().st_size,
            zip_sha256=hashlib.sha256(self.archive.read_bytes()).hexdigest(),
        )
        with self.assertRaisesRegex(self.installer.ManagedInstallError, "artifact_layout"):
            self.installer.verify_managed_artifact(replace(self.plan, artifact=artifact), self.archive)

    def test_no_symlink_or_relative_input(self) -> None:
        link = self.root / "link.zip"
        link.symlink_to(self.archive)
        for path in (link, Path("build.zip")):
            with self.assertRaisesRegex(self.installer.ManagedInstallError, "artifact_file"):
                self.installer.verify_managed_artifact(self.plan, path)
