from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
import unittest

from libs.JBLibs.desired_state import (
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)

from libs.app.desired_state_registry import build_registry
from libs.app.node_red_desired_state_handler import (
    CAPABILITY,
    NodeRedDesiredStateError,
    NodeRedInstanceHandler,
    NodeRedInstanceState,
)
from libs.app.systemd_desired_state_handler import SystemdUnitState


class FakeService:
    def __init__(
        self,
        *,
        enabled_state: str = "disabled",
        active_state: str = "inactive",
    ) -> None:
        self.enabled_state = enabled_state
        self.active_state = active_state
        self.calls: list[str] = []

    def exists(self) -> bool:
        return True

    @property
    def unit_file(self):
        return SimpleNamespace(enabled_str=self.enabled_state)

    def status(self):
        return SimpleNamespace(ActiveState=self.active_state)

    def enable(self, andRun: bool = False):
        self.calls.append(f"enable:{andRun}")
        self.enabled_state = "enabled"
        if andRun:
            self.active_state = "active"
        return True

    def disable(self, withStop: bool = False):
        self.calls.append(f"disable:{withStop}")
        self.enabled_state = "disabled"
        if withStop:
            self.active_state = "inactive"
        return True

    def start(self):
        self.calls.append("start")
        self.active_state = "active"
        return True

    def stop(self):
        self.calls.append("stop")
        self.active_state = "inactive"
        return False

    def resetFailed(self):
        self.calls.append("reset-failed")
        if self.active_state == "failed":
            self.active_state = "inactive"
        return True


@dataclass
class FakeRecord:
    title: str
    port: int
    service: FakeService
    saves: int = 0


class FakeConfig:
    def __init__(self, record: FakeRecord) -> None:
        self._record = record
        self.err = ""
        self.service = record.service
        self.title = record.title
        self.port = record.port
        self.changed = False

    def save(self) -> None:
        if not self.changed:
            return
        self._record.title = self.title
        self._record.port = self.port
        self._record.saves += 1
        # cfg_data.save() restarts by design.
        self._record.service.active_state = "active"
        self.changed = False


class FakeConfigFactory:
    def __init__(self) -> None:
        self.records: dict[str, FakeRecord] = {}

    def add(
        self,
        username: str,
        *,
        title: str,
        port: int,
        enabled_state: str = "disabled",
        active_state: str = "inactive",
    ) -> FakeRecord:
        record = FakeRecord(
            title=title,
            port=port,
            service=FakeService(
                enabled_state=enabled_state,
                active_state=active_state,
            ),
        )
        self.records[username] = record
        return record

    def __call__(self, username: str) -> FakeConfig:
        try:
            return FakeConfig(self.records[username])
        except KeyError:
            return SimpleNamespace(
                err="missing",
                service=None,
                title="",
                port=0,
            )


def op(
    username: str = "nodea",
    *,
    title: str = "Node A",
    port: int = 20001,
    enabled: bool = True,
    running: bool = True,
    action: str = "ensure",
    **extra,
) -> Operation:
    return Operation(
        operation_id=f"node_red.instance:{username}",
        capability=CAPABILITY,
        action=action,
        subject=username,
        params={
            "title": title,
            "port": port,
            "enabled": enabled,
            "running": running,
            **extra,
        },
    )


class NodeRedDesiredStateHandlerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.factory = FakeConfigFactory()
        self.nodea = self.factory.add(
            "nodea",
            title="Old Node",
            port=20000,
            enabled_state="disabled",
            active_state="inactive",
        )
        self.users = [(1, "nodea")]
        self.handler = NodeRedInstanceHandler(
            config_factory=self.factory,
            users_provider=lambda: tuple(self.users),
        )
        self.context = PlanContext(device_id="host-a")
        self.resources = ResourceStore()

    def test_registry_exposes_node_red_capability(self):
        self.assertEqual(
            build_registry().capabilities(),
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

    def test_plan_is_guarded_and_typed(self):
        change = self.handler.plan(
            op(),
            context=self.context,
            resources=self.resources,
        )[0]

        self.assertTrue(change.changed)
        self.assertEqual(change.risk, ChangeRisk.GUARDED)
        self.assertEqual(
            change.before,
            NodeRedInstanceState(
                title="Old Node",
                port=20000,
                service=SystemdUnitState("disabled", "inactive"),
            ),
        )
        self.assertEqual(
            change.after,
            NodeRedInstanceState(
                title="Node A",
                port=20001,
                service=SystemdUnitState("enabled", "active"),
            ),
        )
        self.assertEqual(
            change.reason,
            "Node-RED instance drift: title, port, enabled, running",
        )

    def test_apply_uses_framework_save_then_restores_desired_service_state(self):
        operation = op(
            title="New Node",
            port=21000,
            enabled=False,
            running=False,
        )
        change = self.handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        self.handler.apply(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )

        self.assertEqual(self.nodea.title, "New Node")
        self.assertEqual(self.nodea.port, 21000)
        self.assertEqual(self.nodea.saves, 1)
        self.assertEqual(
            (self.nodea.service.enabled_state, self.nodea.service.active_state),
            ("disabled", "inactive"),
        )
        self.assertIn("stop", self.nodea.service.calls)
        self.assertTrue(
            self.handler.verify(
                operation,
                change,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )
        )

    def test_snapshot_precondition_and_rollback_restore_exact_state(self):
        operation = op(
            title="New Node",
            port=21000,
            enabled=True,
            running=True,
        )
        change = self.handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        snapshot = self.handler.snapshot(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertTrue(
            self.handler.precondition(
                operation,
                change,
                snapshot,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )
        )

        self.handler.apply(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.handler.rollback(
            operation,
            change,
            snapshot,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )

        self.assertEqual(
            (self.nodea.title, self.nodea.port),
            ("Old Node", 20000),
        )
        self.assertEqual(
            (self.nodea.service.enabled_state, self.nodea.service.active_state),
            ("disabled", "inactive"),
        )
        self.assertEqual(self.nodea.saves, 2)

    def test_precondition_detects_external_config_drift(self):
        operation = op()
        change = self.handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        self.nodea.title = "External"
        snapshot = self.handler.snapshot(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertFalse(
            self.handler.precondition(
                operation,
                change,
                snapshot,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )
        )

    def test_port_collision_with_other_instance_fails_closed(self):
        self.factory.add(
            "nodeb",
            title="Node B",
            port=22000,
            enabled_state="enabled",
            active_state="active",
        )
        self.users.append((2, "nodeb"))

        with self.assertRaisesRegex(
            NodeRedDesiredStateError,
            "already owned by another instance",
        ):
            self.handler.plan(
                op(port=22000),
                context=self.context,
                resources=self.resources,
            )

    def test_missing_or_invalid_other_instance_fails_closed(self):
        self.users.append((2, "missing"))
        with self.assertRaisesRegex(
            NodeRedDesiredStateError,
            "missing or its framework config is invalid",
        ):
            self.handler.plan(
                op(),
                context=self.context,
                resources=self.resources,
            )

    def test_secret_bearing_or_unknown_fields_are_rejected(self):
        invalid = (
            op(editor_users=[]),
            op(ui_password_hash="$2b$secret"),
            op(action="delete"),
            op(port=0),
            op(port=65536),
            op(enabled=1),
            op(title="bad\nline"),
        )
        for operation in invalid:
            with self.subTest(params=operation.params, action=operation.action):
                with self.assertRaises(NodeRedDesiredStateError):
                    self.handler.plan(
                        operation,
                        context=self.context,
                        resources=self.resources,
                    )

    def test_unsafe_username_is_rejected_before_config_factory(self):
        calls: list[str] = []

        def factory(username: str):
            calls.append(username)
            raise AssertionError("must not be called")

        handler = NodeRedInstanceHandler(
            config_factory=factory,
            users_provider=lambda: (),
        )
        with self.assertRaises(NodeRedDesiredStateError):
            handler.plan(
                op(username="nodea;rm -rf /"),
                context=self.context,
                resources=self.resources,
            )
        self.assertEqual(calls, [])

    def test_idempotent_state_does_not_save_or_mutate_service(self):
        self.nodea.title = "Node A"
        self.nodea.port = 20001
        self.nodea.service.enabled_state = "enabled"
        self.nodea.service.active_state = "active"

        operation = op()
        change = self.handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        self.assertFalse(change.changed)
        self.assertEqual(
            change.reason,
            "Node-RED instance already matches desired state",
        )
        self.assertEqual(self.nodea.saves, 0)
        self.assertEqual(self.nodea.service.calls, [])


if __name__ == "__main__":
    unittest.main()
