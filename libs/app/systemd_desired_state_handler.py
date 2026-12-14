"""Guarded Desired-State handlers for existing systemd units.

Unit-file content is intentionally outside this capability. Use filesystem.file
for declarative unit-file bytes; this handler owns only enabled/running state of
an already existing reversible service or timer unit.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable, Mapping

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)


SERVICE_CAPABILITY = "systemd.service"
TIMER_CAPABILITY = "systemd.timer"
_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,246}\.(service|timer)$")
_REVERSIBLE_ENABLED = {"enabled", "disabled"}
_REVERSIBLE_ACTIVE = {"active", "inactive"}


class SystemdHandlerError(RuntimeError):
    pass


@dataclass(frozen=True)
class SystemdUnitState:
    enabled_state: str
    active_state: str

    @property
    def enabled(self) -> bool:
        return self.enabled_state == "enabled"

    @property
    def running(self) -> bool:
        return self.active_state == "active"


@dataclass(frozen=True)
class _DesiredState:
    enabled: bool
    running: bool

    def as_state(self) -> SystemdUnitState:
        return SystemdUnitState(
            enabled_state="enabled" if self.enabled else "disabled",
            active_state="active" if self.running else "inactive",
        )


UnitFactory = Callable[[str, str], Any]


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SystemdHandlerError(f"{label} must be an object.")
    return value


def _desired(operation: Operation, capability: str) -> _DesiredState:
    if operation.capability != capability:
        raise SystemdHandlerError("systemd handler capability mismatch.")
    if operation.action != "ensure":
        raise SystemdHandlerError(
            f"{operation.capability} supports only action='ensure'."
        )
    params = _mapping(operation.params, "systemd params")
    extra = set(params) - {"enabled", "running"}
    if extra:
        raise SystemdHandlerError(
            "Unsupported systemd params: " + ", ".join(sorted(extra))
        )
    if set(params) != {"enabled", "running"}:
        raise SystemdHandlerError(
            "systemd params require explicit enabled and running booleans."
        )
    enabled = params["enabled"]
    running = params["running"]
    if type(enabled) is not bool or type(running) is not bool:
        raise SystemdHandlerError("enabled and running must be booleans.")
    return _DesiredState(enabled=enabled, running=running)


def _unit_name(subject: str, capability: str) -> str:
    if not isinstance(subject, str):
        raise SystemdHandlerError("systemd subject must be a unit name.")
    name = subject.strip()
    if name != subject or not name or not _UNIT_RE.fullmatch(name):
        raise SystemdHandlerError("Invalid systemd unit name.")
    if "@" in name or "/" in name:
        raise SystemdHandlerError(
            "Template/instance and path systemd subjects are not supported."
        )
    expected = ".service" if capability == SERVICE_CAPABILITY else ".timer"
    if not name.endswith(expected):
        raise SystemdHandlerError(
            f"{capability} subject must end with {expected}."
        )
    return name


def _default_unit_factory(capability: str, name: str):
    from libs.JBLibs.systemdService import c_service, c_timer

    if capability == SERVICE_CAPABILITY:
        return c_service(name)
    if capability == TIMER_CAPABILITY:
        return c_timer(name, checkService=False)
    raise SystemdHandlerError(f"Unsupported systemd capability: {capability}")


def _raw_state(unit: Any) -> SystemdUnitState:
    try:
        exists = bool(unit.exists())
    except Exception as exc:
        raise SystemdHandlerError(
            f"Cannot inspect systemd unit existence: {type(exc).__name__}"
        ) from exc
    if not exists:
        raise SystemdHandlerError(
            "Systemd Desired-State manages runtime state of existing units only."
        )

    try:
        unit_file = unit.unit_file
        status = unit.status()
        if unit_file is None or status is None:
            raise ValueError("missing systemd status")
        enabled_state = str(unit_file.enabled_str).strip().lower()
        active_state = str(status.ActiveState).strip().lower()
    except Exception as exc:
        raise SystemdHandlerError(
            f"Cannot inspect systemd unit state: {type(exc).__name__}"
        ) from exc
    return SystemdUnitState(enabled_state, active_state)


def _validated_state(state: SystemdUnitState) -> SystemdUnitState:
    if state.enabled_state not in _REVERSIBLE_ENABLED:
        raise SystemdHandlerError(
            "Systemd unit enable state is not safely reversible "
            f"({state.enabled_state or 'unknown'})."
        )
    if state.active_state not in _REVERSIBLE_ACTIVE:
        raise SystemdHandlerError(
            "Systemd unit active state is not safely reversible "
            f"({state.active_state or 'unknown'})."
        )
    return state


def _state(unit: Any, *, recover_failed: bool = False) -> SystemdUnitState:
    state = _raw_state(unit)
    if recover_failed and state.active_state == "failed":
        try:
            ok = unit.resetFailed()
        except Exception as exc:
            raise SystemdHandlerError(
                f"Systemd failed-state recovery failed: {type(exc).__name__}"
            ) from exc
        if ok is not True:
            raise SystemdHandlerError("Systemd failed-state recovery did not verify.")
        state = _raw_state(unit)
    return _validated_state(state)


def _mutate(
    unit: Any,
    target: SystemdUnitState,
    *,
    recover_failed: bool = False,
) -> None:
    current = _state(unit, recover_failed=recover_failed)

    if current.enabled != target.enabled:
        try:
            if target.enabled:
                unit.enable(False)
            else:
                unit.disable(False)
        except Exception as exc:
            raise SystemdHandlerError(
                f"Systemd enable-state mutation failed: {type(exc).__name__}"
            ) from exc
        current = _state(unit, recover_failed=recover_failed)
        if current.enabled != target.enabled:
            raise SystemdHandlerError("Systemd enable-state mutation did not verify.")

    if current.running != target.running:
        try:
            if target.running:
                unit.start()
            else:
                unit.stop()
        except Exception as exc:
            raise SystemdHandlerError(
                f"Systemd runtime-state mutation failed: {type(exc).__name__}"
            ) from exc
        current = _state(unit, recover_failed=recover_failed)
        if current.running != target.running:
            raise SystemdHandlerError("Systemd runtime-state mutation did not verify.")


def read_reversible_unit_state(unit: Any) -> SystemdUnitState:
    """Return exact reversible enabled/runtime state for an existing unit."""
    return _state(unit)


def mutate_reversible_unit_state(
    unit: Any,
    target: SystemdUnitState,
    *,
    recover_failed: bool = False,
) -> None:
    """Mutate an existing unit through the verified reversible-state backend."""
    _mutate(unit, target, recover_failed=recover_failed)


class _BaseSystemdHandler:
    capability = ""

    def __init__(self, *, unit_factory: UnitFactory | None = None) -> None:
        self._unit_factory = unit_factory or _default_unit_factory

    def _unit(self, operation: Operation):
        name = _unit_name(operation.subject, self.capability)
        try:
            return self._unit_factory(self.capability, name)
        except SystemdHandlerError:
            raise
        except Exception as exc:
            raise SystemdHandlerError(
                f"Cannot construct systemd unit adapter: {type(exc).__name__}"
            ) from exc

    def plan(
        self,
        operation: Operation,
        *,
        context: PlanContext,
        resources: ResourceStore,
    ) -> tuple[Change, ...]:
        desired = _desired(operation, self.capability)
        current = _state(self._unit(operation))
        after = desired.as_state()
        fields: list[str] = []
        if current.enabled != after.enabled:
            fields.append("enabled")
        if current.running != after.running:
            fields.append("running")
        changed = bool(fields)
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                before=current,
                after=after,
                risk=ChangeRisk.GUARDED,
                reason=(
                    "systemd state drift: " + ", ".join(fields)
                    if changed
                    else "systemd unit already matches desired state"
                ),
                changed=changed,
            ),
        )

    def snapshot(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> SystemdUnitState:
        return _state(self._unit(operation))

    def precondition(
        self,
        operation: Operation,
        change: Change,
        snapshot: SystemdUnitState,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        return isinstance(snapshot, SystemdUnitState) and snapshot == change.before

    def apply(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        _desired(operation, self.capability)
        if not isinstance(change.after, SystemdUnitState):
            raise SystemdHandlerError("Invalid systemd desired Change state.")
        _mutate(self._unit(operation), change.after)

    def verify(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        try:
            _desired(operation, self.capability)
            return _state(self._unit(operation)) == change.after
        except SystemdHandlerError:
            return False

    def rollback(
        self,
        operation: Operation,
        change: Change,
        snapshot: SystemdUnitState,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        if not isinstance(snapshot, SystemdUnitState):
            raise SystemdHandlerError("Invalid systemd rollback snapshot.")
        _mutate(
            self._unit(operation),
            snapshot,
            recover_failed=True,
        )


class SystemdServiceHandler(_BaseSystemdHandler):
    capability = SERVICE_CAPABILITY


class SystemdTimerHandler(_BaseSystemdHandler):
    capability = TIMER_CAPABILITY
