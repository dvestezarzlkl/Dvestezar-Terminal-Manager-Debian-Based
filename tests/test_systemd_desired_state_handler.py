from __future__ import annotations

from types import SimpleNamespace
import unittest

from libs.JBLibs.desired_state import (
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)

from libs.app.desired_state_registry import build_registry
from libs.app.systemd_desired_state_handler import (
    SERVICE_CAPABILITY,
    TIMER_CAPABILITY,
    SystemdHandlerError,
    SystemdServiceHandler,
    SystemdTimerHandler,
    SystemdUnitState,
)


class FakeUnit:
    def __init__(
        self,
        *,
        exists: bool = True,
        enabled_state: str = "disabled",
        active_state: str = "inactive",
    ) -> None:
        self.exists_value = exists
        self.enabled_state = enabled_state
        self.active_state = active_state
        self.calls: list[str] = []

    def exists(self) -> bool:
        return self.exists_value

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
        # JBLibs c_unit.stop() historically returns current running state,
        # therefore a successful stop may return False. Desired-State must
        # verify by read-back instead of trusting this return value.
        return False

    def resetFailed(self):
        self.calls.append("reset-failed")
        if self.active_state == "failed":
            self.active_state = "inactive"
        return True


class FakeFactory:
    def __init__(self) -> None:
        self.units: dict[tuple[str, str], FakeUnit] = {}
        self.calls: list[tuple[str, str]] = []

    def add(self, capability: str, name: str, unit: FakeUnit) -> FakeUnit:
        self.units[(capability, name)] = unit
        return unit

    def __call__(self, capability: str, name: str) -> FakeUnit:
        self.calls.append((capability, name))
        return self.units[(capability, name)]


def op(
    capability: str,
    subject: str,
    *,
    enabled: bool = True,
    running: bool = True,
    action: str = "ensure",
    **extra,
) -> Operation:
    return Operation(
        operation_id=f"{capability}:{subject}",
        capability=capability,
        action=action,
        subject=subject,
        params={"enabled": enabled, "running": running, **extra},
    )


class SystemdDesiredStateHandlerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.context = PlanContext(device_id="host-a")
        self.resources = ResourceStore()

    def test_registry_exposes_systemd_capabilities(self):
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

    def test_service_plan_is_guarded_and_uses_raw_reversible_state(self):
        factory = FakeFactory()
        factory.add(
            SERVICE_CAPABILITY,
            "demo.service",
            FakeUnit(enabled_state="disabled", active_state="inactive"),
        )
        handler = SystemdServiceHandler(unit_factory=factory)
        change = handler.plan(
            op(SERVICE_CAPABILITY, "demo.service"),
            context=self.context,
            resources=self.resources,
        )[0]

        self.assertTrue(change.changed)
        self.assertEqual(change.risk, ChangeRisk.GUARDED)
        self.assertEqual(
            change.before,
            SystemdUnitState("disabled", "inactive"),
        )
        self.assertEqual(
            change.after,
            SystemdUnitState("enabled", "active"),
        )
        self.assertEqual(change.reason, "systemd state drift: enabled, running")

    def test_service_apply_verify_and_rollback_restore_exact_state(self):
        factory = FakeFactory()
        unit = factory.add(
            SERVICE_CAPABILITY,
            "demo.service",
            FakeUnit(enabled_state="disabled", active_state="inactive"),
        )
        handler = SystemdServiceHandler(unit_factory=factory)
        operation = op(SERVICE_CAPABILITY, "demo.service")

        change = handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        snapshot = handler.snapshot(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertTrue(
            handler.precondition(
                operation,
                change,
                snapshot,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )
        )

        handler.apply(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertEqual(unit.enabled_state, "enabled")
        self.assertEqual(unit.active_state, "active")
        self.assertTrue(
            handler.verify(
                operation,
                change,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )
        )

        handler.rollback(
            operation,
            change,
            snapshot,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertEqual(unit.enabled_state, "disabled")
        self.assertEqual(unit.active_state, "inactive")
        self.assertIn("enable:False", unit.calls)
        self.assertIn("start", unit.calls)
        self.assertIn("disable:False", unit.calls)
        self.assertIn("stop", unit.calls)

    def test_rollback_recovers_failed_state_before_exact_restore(self):
        factory = FakeFactory()
        unit = factory.add(
            SERVICE_CAPABILITY,
            "demo.service",
            FakeUnit(enabled_state="disabled", active_state="inactive"),
        )
        handler = SystemdServiceHandler(unit_factory=factory)
        operation = op(SERVICE_CAPABILITY, "demo.service")
        change = handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        snapshot = handler.snapshot(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )

        # Simulate a partial Apply that enabled the unit but a subsequent start
        # left systemd in FAILED.
        unit.enabled_state = "enabled"
        unit.active_state = "failed"
        handler.rollback(
            operation,
            change,
            snapshot,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )

        self.assertEqual((unit.enabled_state, unit.active_state), ("disabled", "inactive"))
        self.assertEqual(unit.calls, ["reset-failed", "disable:False"])

    def test_running_disabled_is_valid_independent_state(self):
        factory = FakeFactory()
        unit = factory.add(
            SERVICE_CAPABILITY,
            "manual.service",
            FakeUnit(enabled_state="enabled", active_state="inactive"),
        )
        handler = SystemdServiceHandler(unit_factory=factory)
        operation = op(
            SERVICE_CAPABILITY,
            "manual.service",
            enabled=False,
            running=True,
        )
        change = handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        handler.apply(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertEqual((unit.enabled_state, unit.active_state), ("disabled", "active"))
        self.assertEqual(unit.calls, ["disable:False", "start"])

    def test_no_change_is_idempotent(self):
        factory = FakeFactory()
        unit = factory.add(
            TIMER_CAPABILITY,
            "cleanup.timer",
            FakeUnit(enabled_state="enabled", active_state="active"),
        )
        handler = SystemdTimerHandler(unit_factory=factory)
        operation = op(TIMER_CAPABILITY, "cleanup.timer")
        change = handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]

        self.assertFalse(change.changed)
        self.assertEqual(change.reason, "systemd unit already matches desired state")
        self.assertEqual(unit.calls, [])

    def test_precondition_detects_state_drift(self):
        factory = FakeFactory()
        unit = factory.add(
            SERVICE_CAPABILITY,
            "demo.service",
            FakeUnit(enabled_state="disabled", active_state="inactive"),
        )
        handler = SystemdServiceHandler(unit_factory=factory)
        operation = op(SERVICE_CAPABILITY, "demo.service")
        change = handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]

        unit.active_state = "active"
        snapshot = handler.snapshot(
            operation,
            change,
            context=SimpleNamespace(run_id="run"),
            resources=self.resources,
        )
        self.assertFalse(
            handler.precondition(
                operation,
                change,
                snapshot,
                context=SimpleNamespace(run_id="run"),
                resources=self.resources,
            )
        )

    def test_missing_and_non_reversible_states_fail_closed(self):
        cases = (
            FakeUnit(exists=False),
            FakeUnit(enabled_state="static"),
            FakeUnit(enabled_state="masked"),
            FakeUnit(active_state="failed"),
            FakeUnit(active_state="activating"),
        )
        for index, unit in enumerate(cases):
            with self.subTest(index=index):
                factory = FakeFactory()
                factory.add(SERVICE_CAPABILITY, "demo.service", unit)
                handler = SystemdServiceHandler(unit_factory=factory)
                with self.assertRaises(SystemdHandlerError):
                    handler.plan(
                        op(SERVICE_CAPABILITY, "demo.service"),
                        context=self.context,
                        resources=self.resources,
                    )

    def test_contract_rejects_templates_wrong_suffix_and_untyped_params(self):
        factory = FakeFactory()
        handler = SystemdServiceHandler(unit_factory=factory)
        bad = (
            op(SERVICE_CAPABILITY, "demo@x.service"),
            op(SERVICE_CAPABILITY, "demo.timer"),
            op(SERVICE_CAPABILITY, "/etc/systemd/system/demo.service"),
            op(SERVICE_CAPABILITY, "demo.service", action="delete"),
            op(SERVICE_CAPABILITY, "demo.service", enabled=1),
            op(SERVICE_CAPABILITY, "demo.service", extra=True),
        )
        for operation in bad:
            with self.subTest(subject=operation.subject, params=operation.params):
                with self.assertRaises(SystemdHandlerError):
                    handler.plan(
                        operation,
                        context=self.context,
                        resources=self.resources,
                    )

    def test_timer_uses_timer_capability_and_factory(self):
        factory = FakeFactory()
        factory.add(
            TIMER_CAPABILITY,
            "cleanup.timer",
            FakeUnit(enabled_state="disabled", active_state="inactive"),
        )
        handler = SystemdTimerHandler(unit_factory=factory)
        operation = op(TIMER_CAPABILITY, "cleanup.timer")
        change = handler.plan(
            operation,
            context=self.context,
            resources=self.resources,
        )[0]
        self.assertTrue(change.changed)
        self.assertEqual(factory.calls[-1], (TIMER_CAPABILITY, "cleanup.timer"))


if __name__ == "__main__":
    unittest.main()
