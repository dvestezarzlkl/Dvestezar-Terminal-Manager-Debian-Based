from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from libs.JBLibs.desired_state import (
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)

from libs.app.desired_state_registry import build_registry
from libs.app import firewall_desired_state_handler as handler
from libs.app.menus.app_40_firewall import apply as firewall_apply
from libs.app.menus.app_40_firewall.apply import (
    ApplyPaths,
    ApplyResult,
    FirewallApplyInspection,
    inspect_local_config,
    restore_apply_backup,
)
from libs.app.menus.app_40_firewall.config import FirewallConfig


def candidate(
    *,
    current_hash: str,
    desired_hash: str,
    content: str,
    changed: bool,
):
    return SimpleNamespace(
        current_hash=current_hash,
        desired_hash=desired_hash,
        content=content,
        changed=changed,
    )


def inspection(
    *,
    service_status: str = "active",
    current4: str = "current4",
    desired4: str = "desired4",
    changed4: bool = True,
    current6: str = "current6",
    desired6: str = "desired6",
    changed6: bool = False,
    before4_hash: str = "before4",
    before6_hash: str = "before6",
) -> FirewallApplyInspection:
    return FirewallApplyInspection(
        plan=SimpleNamespace(
            ipv4=candidate(
                current_hash=current4,
                desired_hash=desired4,
                content="candidate-v4\n",
                changed=changed4,
            ),
            ipv6=candidate(
                current_hash=current6,
                desired_hash=desired6,
                content="candidate-v6\n",
                changed=changed6,
            ),
        ),
        service_status=service_status,
        before4_hash=before4_hash,
        before6_hash=before6_hash,
    )


def operation(expected_hash: str) -> Operation:
    return Operation(
        operation_id="firewall.policy:local",
        capability="firewall.policy",
        action="ensure",
        subject="local",
        params={"expected_policy_hash": expected_hash},
    )


class FirewallDesiredStateHandlerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.context = PlanContext(device_id="host-a")
        self.resources = ResourceStore()
        self.config = FirewallConfig()

    def _expected_hash(self, value: FirewallApplyInspection) -> str:
        return handler._policy_hash(value)

    def test_registry_exposes_firewall_capability_without_apply_wiring(self):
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

    def test_plan_is_guarded_and_identifies_only_runtime_hash_drift(self):
        state = inspection(changed4=True, changed6=True)
        expected = self._expected_hash(state)
        policy = handler.FirewallPolicyHandler()

        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=state
        ):
            change = policy.plan(
                operation(expected),
                context=self.context,
                resources=self.resources,
            )[0]

        self.assertTrue(change.changed)
        self.assertEqual(change.risk, ChangeRisk.GUARDED)
        self.assertEqual(change.reason, "firewall policy drift: ipv4, ipv6")
        self.assertEqual(change.before.policy_hash, expected)
        self.assertEqual(change.after.policy_hash, expected)
        self.assertEqual(change.after.service_status, "active")
        self.assertNotIn("candidate-v4", repr(change))
        self.assertNotIn("candidate-v6", repr(change))

    def test_inactive_ufw_is_guarded_change_even_without_file_drift(self):
        state = inspection(
            service_status="inactive",
            current4="same4",
            desired4="same4",
            changed4=False,
            current6="same6",
            desired6="same6",
            changed6=False,
        )
        expected = self._expected_hash(state)
        policy = handler.FirewallPolicyHandler()

        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=state
        ):
            change = policy.plan(
                operation(expected),
                context=self.context,
                resources=self.resources,
            )[0]

        self.assertTrue(change.changed)
        self.assertEqual(change.reason, "firewall policy drift: activation")

    def test_expected_policy_hash_is_a_hard_source_guard(self):
        state = inspection()
        policy = handler.FirewallPolicyHandler()
        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=state
        ):
            with self.assertRaises(handler.FirewallDesiredStateError):
                policy.plan(
                    operation("0" * 64),
                    context=self.context,
                    resources=self.resources,
                )

    def test_apply_requires_explicit_local_acknowledgement_wiring(self):
        state = inspection()
        expected = self._expected_hash(state)
        policy = handler.FirewallPolicyHandler()
        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=state
        ):
            change = policy.plan(
                operation(expected),
                context=self.context,
                resources=self.resources,
            )[0]
            with self.assertRaisesRegex(
                handler.FirewallDesiredStateError,
                "explicitly wired local guarded",
            ):
                policy.apply(
                    operation(expected),
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=self.resources,
                )

    def test_apply_uses_existing_guarded_backend_and_records_backup(self):
        state = inspection()
        expected = self._expected_hash(state)
        acknowledge = lambda token, expires_at: True
        policy = handler.FirewallPolicyHandler(acknowledge=acknowledge)

        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=state
        ), patch.object(
            handler,
            "apply_local_config",
            return_value=ApplyResult("APPLIED", True, False, "/backup/one"),
        ) as apply:
            change = policy.plan(
                operation(expected),
                context=self.context,
                resources=self.resources,
            )[0]
            policy.apply(
                operation(expected),
                change,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )

        apply.assert_called_once()
        self.assertEqual(
            policy._transactions[("run", "firewall.policy:local")],
            handler._AppliedTransaction("/backup/one", True, False),
        )

    def test_internal_guarded_rollback_result_is_not_reported_as_apply(self):
        state = inspection()
        expected = self._expected_hash(state)
        policy = handler.FirewallPolicyHandler(
            acknowledge=lambda token, expires_at: False
        )
        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=state
        ), patch.object(
            handler,
            "apply_local_config",
            return_value=ApplyResult("ROLLED_BACK", True, False, "/backup/one"),
        ):
            change = policy.plan(
                operation(expected),
                context=self.context,
                resources=self.resources,
            )[0]
            with self.assertRaisesRegex(
                handler.FirewallDesiredStateError,
                "was rolled back",
            ):
                policy.apply(
                    operation(expected),
                    change,
                    context=SimpleNamespace(run_id="run"),
                    resources=self.resources,
                )

    def test_rollback_reuses_apply_backup_and_requires_exact_snapshot_state(self):
        before = inspection()
        expected = self._expected_hash(before)
        policy = handler.FirewallPolicyHandler(
            acknowledge=lambda token, expires_at: True
        )
        op = operation(expected)

        with patch.object(handler, "_effective_config", return_value=self.config), patch.object(
            handler, "inspect_local_config", return_value=before
        ):
            change = policy.plan(
                op,
                context=self.context,
                resources=self.resources,
            )[0]
            snapshot = policy.snapshot(
                op,
                change,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )

        policy._transactions[("run", op.operation_id)] = handler._AppliedTransaction(
            "/backup/one",
            True,
            False,
        )
        with patch.object(handler, "restore_apply_backup") as restore, patch.object(
            handler, "inspect_local_config", return_value=before
        ):
            policy.rollback(
                op,
                change,
                snapshot,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )

        restore.assert_called_once_with(
            "/backup/one",
            touched_ipv4=True,
            touched_ipv6=False,
            paths=policy._paths,
        )

    def test_contract_rejects_transport_or_extra_policy_fields(self):
        policy = handler.FirewallPolicyHandler()
        invalid = (
            Operation(
                operation_id="bad-subject",
                capability="firewall.policy",
                action="ensure",
                subject="remote",
                params={"expected_policy_hash": "0" * 64},
            ),
            Operation(
                operation_id="bad-action",
                capability="firewall.policy",
                action="apply",
                subject="local",
                params={"expected_policy_hash": "0" * 64},
            ),
            Operation(
                operation_id="rules-transport",
                capability="firewall.policy",
                action="ensure",
                subject="local",
                params={
                    "expected_policy_hash": "0" * 64,
                    "rules": [],
                },
            ),
        )
        for item in invalid:
            with self.subTest(operation_id=item.operation_id):
                with self.assertRaises(handler.FirewallDesiredStateError):
                    policy.plan(
                        item,
                        context=self.context,
                        resources=self.resources,
                    )


class FirewallApplyBridgeTests(unittest.TestCase):
    def _paths(self, root: Path) -> ApplyPaths:
        return ApplyPaths(
            before4=root / "before.rules",
            before6=root / "before6.rules",
            state=root / "state.json",
            backups=root / "backups",
            pending_ack=root / "pending.json",
            user4=root / "user.rules",
            user6=root / "user6.rules",
        )

    def test_inspection_is_read_only_and_hashes_exact_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = self._paths(root)
            paths.before4.write_text("before4\n", encoding="utf-8")
            paths.before6.write_text("before6\n", encoding="utf-8")
            fake_plan = SimpleNamespace(ipv4=object(), ipv6=object())

            with patch.object(
                firewall_apply,
                "inspect_ufw_service",
                return_value=SimpleNamespace(detected=True, status="active"),
            ), patch.object(
                firewall_apply,
                "build_apply_plan",
                return_value=fake_plan,
            ) as build:
                result = inspect_local_config(FirewallConfig(), paths=paths)

            self.assertIs(result.plan, fake_plan)
            self.assertEqual(result.service_status, "active")
            self.assertEqual(
                result.before4_hash,
                hashlib.sha256(b"before4\n").hexdigest(),
            )
            self.assertEqual(
                result.before6_hash,
                hashlib.sha256(b"before6\n").hexdigest(),
            )
            build.assert_called_once_with(
                FirewallConfig(),
                before4="before4\n",
                before6="before6\n",
            )

    def test_restore_apply_backup_uses_only_managed_backup_and_verifies_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = self._paths(root)
            paths.backups.mkdir()
            paths.before4.write_text("new4\n", encoding="utf-8")
            paths.before6.write_text("untouched6\n", encoding="utf-8")

            backup = paths.backups / "20261214-test"
            backup.mkdir()
            (backup / "before.rules").write_text("old4\n", encoding="utf-8")
            (backup / "before6.rules").write_text("old6\n", encoding="utf-8")
            (backup / "metadata.json").write_text(
                json.dumps(
                    {
                        "created_at": "2026-12-14T00:00:00+01:00",
                        "was_active": False,
                        "files": {"before4": True, "before6": True},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            calls: list[list[str]] = []

            def runner(argv, **kwargs):
                calls.append(list(argv))
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch.object(
                firewall_apply,
                "_binary",
                return_value="/usr/sbin/ufw",
            ), patch.object(
                firewall_apply,
                "inspect_ufw_service",
                return_value=SimpleNamespace(detected=True, status="inactive"),
            ):
                restore_apply_backup(
                    str(backup),
                    touched_ipv4=True,
                    touched_ipv6=False,
                    paths=paths,
                    runner=runner,
                )

            self.assertEqual(paths.before4.read_text(encoding="utf-8"), "old4\n")
            self.assertEqual(
                paths.before6.read_text(encoding="utf-8"),
                "untouched6\n",
            )
            self.assertEqual(calls, [["/usr/sbin/ufw", "disable"]])

    def test_restore_rejects_symlink_target_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = self._paths(root)
            paths.backups.mkdir()
            outside_target = root / "outside.rules"
            outside_target.write_text("outside\n", encoding="utf-8")
            paths.before4.symlink_to(outside_target)
            paths.before6.write_text("before6\n", encoding="utf-8")

            backup = paths.backups / "20261214-symlink"
            backup.mkdir()
            (backup / "before.rules").write_text("old4\n", encoding="utf-8")
            (backup / "before6.rules").write_text("old6\n", encoding="utf-8")
            (backup / "metadata.json").write_text(
                json.dumps(
                    {
                        "created_at": "2026-12-14T00:00:00+01:00",
                        "was_active": True,
                        "files": {"before4": True, "before6": True},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            calls: list[list[str]] = []

            with patch.object(
                firewall_apply,
                "_binary",
                return_value="/usr/sbin/ufw",
            ):
                with self.assertRaisesRegex(
                    firewall_apply.FirewallApplyError,
                    "unsafe firewall rollback target",
                ):
                    restore_apply_backup(
                        str(backup),
                        touched_ipv4=True,
                        touched_ipv6=False,
                        paths=paths,
                        runner=lambda argv, **kwargs: calls.append(list(argv)),
                    )

            self.assertEqual(outside_target.read_text(encoding="utf-8"), "outside\n")
            self.assertEqual(calls, [])

    def test_restore_rejects_backup_outside_managed_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = self._paths(root)
            paths.backups.mkdir()
            outside = root / "outside"
            outside.mkdir()
            with self.assertRaises(firewall_apply.FirewallApplyError):
                restore_apply_backup(
                    str(outside),
                    touched_ipv4=True,
                    touched_ipv6=False,
                    paths=paths,
                    runner=lambda *args, **kwargs: None,
                )


if __name__ == "__main__":
    unittest.main()
