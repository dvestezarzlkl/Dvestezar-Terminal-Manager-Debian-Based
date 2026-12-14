from __future__ import annotations

import grp
import os
from pathlib import Path
import pwd
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.JBLibs.desired_state import (
    ChangeRisk,
    Operation,
    PlanContext,
    Resource,
    ResourceEncoding,
    ResourceStore,
)

from libs.app import filesystem_desired_state_handler as handler
from libs.app.desired_state_registry import build_registry


class FilesystemDesiredStateHandlerTests(unittest.TestCase):
    def _resources(
        self,
        *,
        name: str = "config",
        value: str = "new-value\n",
        encoding: ResourceEncoding = ResourceEncoding.TEXT,
    ) -> ResourceStore:
        return ResourceStore(
            {
                name: Resource(
                    name=name,
                    encoding=encoding,
                    value=value,
                )
            }
        )

    def _file_operation(self, path: Path, **params) -> Operation:
        values = {
            "resource": "config",
            "mode": "0600",
            "owner": "test-owner",
            "group": "test-group",
        }
        values.update(params)
        return Operation(
            operation_id="filesystem.file:test",
            capability="filesystem.file",
            action="ensure",
            subject=str(path),
            params=values,
        )

    def _dir_operation(self, path: Path, **params) -> Operation:
        values = {
            "mode": "0750",
            "owner": "test-owner",
            "group": "test-group",
        }
        values.update(params)
        return Operation(
            operation_id="filesystem.directory:test",
            capability="filesystem.directory",
            action="ensure",
            subject=str(path),
            params=values,
        )

    def _identity_patches(self):
        return (
            patch.object(
                handler.pwd,
                "getpwnam",
                return_value=SimpleNamespace(pw_uid=os.getuid()),
            ),
            patch.object(
                handler.grp,
                "getgrnam",
                return_value=SimpleNamespace(gr_gid=os.getgid()),
            ),
        )

    def test_registry_exposes_filesystem_capabilities_lazily(self):
        registry = build_registry()
        self.assertEqual(
            registry.capabilities(),
            (
                "filesystem.directory",
                "filesystem.file",
                "firewall.policy",
                "identity.user",
                "node_red.instance",
                "systemd.service",
                "systemd.timer",
            ),
        )

    def test_file_plan_is_guarded_and_contains_only_digest_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "managed.conf"
            target.write_bytes(b"old-secret\n")
            target.chmod(0o600)
            operation = self._file_operation(target)
            file_handler = handler.FilesystemFileHandler()
            owner_patch, group_patch = self._identity_patches()
            with owner_patch, group_patch:
                changes = file_handler.plan(
                    operation,
                    context=PlanContext(device_id="host-a"),
                    resources=self._resources(value="new-secret\n"),
                )

        self.assertEqual(len(changes), 1)
        change = changes[0]
        self.assertTrue(change.changed)
        self.assertEqual(change.risk, ChangeRisk.GUARDED)
        self.assertEqual(change.before.kind, "file")
        self.assertEqual(change.after.kind, "file")
        rendered = repr(change)
        self.assertNotIn("old-secret", rendered)
        self.assertNotIn("new-secret", rendered)
        self.assertEqual(len(change.before.sha256), 64)
        self.assertEqual(len(change.after.sha256), 64)
        self.assertIn("content", change.reason)

    def test_file_apply_verify_and_rollback_restore_exact_prior_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "managed.conf"
            target.write_bytes(b"before\n")
            target.chmod(0o640)
            operation = self._file_operation(target, mode="0600")
            resources = self._resources(value="after\n")
            file_handler = handler.FilesystemFileHandler()
            owner_patch, group_patch = self._identity_patches()
            with owner_patch, group_patch:
                change = file_handler.plan(
                    operation,
                    context=PlanContext(device_id="host-a"),
                    resources=resources,
                )[0]
                snapshot = file_handler.snapshot(
                    operation,
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )
                self.assertTrue(
                    file_handler.precondition(
                        operation,
                        change,
                        snapshot,
                        context=SimpleNamespace(run_id="run"),
                        resources=resources,
                    )
                )
                file_handler.apply(
                    operation,
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )
                self.assertTrue(
                    file_handler.verify(
                        operation,
                        change,
                        context=SimpleNamespace(run_id="run"),
                        resources=resources,
                    )
                )
                file_handler.rollback(
                    operation,
                    change,
                    snapshot,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )

            self.assertEqual(target.read_bytes(), b"before\n")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_precondition_detects_drift_between_plan_and_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "managed.conf"
            target.write_bytes(b"before\n")
            target.chmod(0o600)
            operation = self._file_operation(target)
            resources = self._resources(value="after\n")
            file_handler = handler.FilesystemFileHandler()
            owner_patch, group_patch = self._identity_patches()
            with owner_patch, group_patch:
                change = file_handler.plan(
                    operation,
                    context=PlanContext(device_id="host-a"),
                    resources=resources,
                )[0]
                target.write_bytes(b"external-drift\n")
                snapshot = file_handler.snapshot(
                    operation,
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )
                self.assertFalse(
                    file_handler.precondition(
                        operation,
                        change,
                        snapshot,
                        context=SimpleNamespace(run_id="run"),
                        resources=resources,
                    )
                )
            self.assertEqual(target.read_bytes(), b"external-drift\n")

    def test_directory_create_verify_and_rollback_remove_only_empty_leaf(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "managed"
            operation = self._dir_operation(target)
            resources = ResourceStore()
            dir_handler = handler.FilesystemDirectoryHandler()
            owner_patch, group_patch = self._identity_patches()
            with owner_patch, group_patch:
                change = dir_handler.plan(
                    operation,
                    context=PlanContext(device_id="host-a"),
                    resources=resources,
                )[0]
                snapshot = dir_handler.snapshot(
                    operation,
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )
                dir_handler.apply(
                    operation,
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )
                self.assertTrue(target.is_dir())
                self.assertTrue(
                    dir_handler.verify(
                        operation,
                        change,
                        context=SimpleNamespace(run_id="run"),
                        resources=resources,
                    )
                )
                dir_handler.rollback(
                    operation,
                    change,
                    snapshot,
                    context=SimpleNamespace(run_id="run"),
                    resources=resources,
                )
            self.assertFalse(target.exists())

    def test_type_replacement_and_external_reference_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "directory"
            directory.mkdir()
            file_handler = handler.FilesystemFileHandler()
            owner_patch, group_patch = self._identity_patches()
            with owner_patch, group_patch:
                with self.assertRaises(handler.FilesystemHandlerError):
                    file_handler.plan(
                        self._file_operation(directory),
                        context=PlanContext(device_id="host-a"),
                        resources=self._resources(),
                    )
                with self.assertRaises(handler.FilesystemHandlerError):
                    file_handler.plan(
                        self._file_operation(root / "reference"),
                        context=PlanContext(device_id="host-a"),
                        resources=self._resources(
                            value="vault:item",
                            encoding=ResourceEncoding.REFERENCE,
                        ),
                    )

    def test_invalid_contract_fields_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            file_handler = handler.FilesystemFileHandler()
            owner_patch, group_patch = self._identity_patches()
            with owner_patch, group_patch:
                with self.assertRaises(handler.FilesystemHandlerError):
                    file_handler.plan(
                        self._file_operation(root / "bad", extra="no"),
                        context=PlanContext(device_id="host-a"),
                        resources=self._resources(),
                    )
                with self.assertRaises(handler.FilesystemHandlerError):
                    file_handler.plan(
                        self._file_operation(root / "bad-mode", mode="644"),
                        context=PlanContext(device_id="host-a"),
                        resources=self._resources(),
                    )
                with self.assertRaises(handler.FilesystemHandlerError):
                    file_handler.plan(
                        Operation(
                            operation_id="filesystem.file:delete",
                            capability="filesystem.file",
                            action="delete",
                            subject=str(root / "delete"),
                            params={
                                "resource": "config",
                                "mode": "0600",
                                "owner": "test-owner",
                                "group": "test-group",
                            },
                        ),
                        context=PlanContext(device_id="host-a"),
                        resources=self._resources(),
                    )


if __name__ == "__main__":
    unittest.main()
