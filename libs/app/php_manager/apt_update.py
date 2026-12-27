"""Switch a migrated PHP 8.2 service between verified immutable builds."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
import json
from pathlib import Path
import re
from typing import Iterator

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .apt_retirement import (
    CONF, SERVICE, STATE, Retirement, _standalone, _state_data, review_migrated_runtime,
)
from .apt_runtime import CURRENT, POOL_CONFIG, ROOT, configure_update_candidate, transition_plan, validate_candidate
from .apt_transition import (
    BUILDS, DROPIN, UNIT, MigratedBuild, _check_override, _checked_build, _manifest, _override,
    _pointer, _publish_build, _read_saved_build, _tree, retirement_lock,
)
from .managed_health import WebProbe
from .managed_install import ManagedInstallError, _check_runtime_libraries, _staged_php
from .managed_revisions import publish_link


PREVIOUS = ROOT / "previous.json"


@dataclass(frozen=True)
class BuildSwitch:
    """A reviewed candidate or rollback, bound to the current service and local records."""

    archive: Path | None
    origin: Retirement
    target: MigratedBuild
    control: ManagedPathSnapshot
    history: ManagedPathSnapshot


def _previous_path(current: Path, snapshot: ManagedPathSnapshot) -> Path | None:
    if snapshot.kind == "missing":
        return None
    if snapshot.kind != "file" or snapshot.uid != 0 or snapshot.mode != 0o600:
        raise ManagedInstallError("receipt_check")
    try:
        record = json.loads(snapshot.data)
        active, saved = record["current"], record["previous"]
        if (record["schema"] != 1
                or not all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                           for value in (active, saved))
                or active == saved):
            raise ValueError("Invalid previous build")
    except (ValueError, KeyError, TypeError) as error:
        raise ManagedInstallError("receipt_check") from error
    return BUILDS / saved if active == current.name else None


def migration_builds() -> tuple[MigratedBuild, MigratedBuild | None]:
    """Read the recorded versions for the menu. Apply repeats the full live review."""
    current = _pointer()
    if current is None or current.parent != BUILDS:
        raise ManagedInstallError("receipt_check")
    origin = _read_saved_build(current)
    previous = _previous_path(current, snapshot_managed_path(PREVIOUS))
    if previous is None:
        return origin, None
    saved = _read_saved_build(_checked_build(previous))
    if saved.baseline != origin.baseline:
        raise ManagedInstallError("receipt_check")
    return origin, saved


def _control_snapshot(origin: Retirement) -> ManagedPathSnapshot:
    path, expected = (STATE, _state_data(origin)) if origin.backup else (DROPIN, _override(origin.build.name))
    saved = snapshot_managed_path(path)
    if saved.data != expected:
        raise ManagedInstallError("plan_changed")
    return saved


@contextmanager
def _review(archive: Path | None, probe: WebProbe) -> Iterator[tuple[BuildSwitch, Path]]:
    origin = review_migrated_runtime(probe)
    touch_runtime_operation()
    control = _control_snapshot(origin)
    history = snapshot_managed_path(PREVIOUS)
    previous = _previous_path(origin.build, history)
    pool_config = CONF if origin.backup else POOL_CONFIG
    if archive is None:
        if previous is None:
            raise ManagedInstallError("no_previous")
        target = _read_saved_build(_checked_build(previous))
        if target.baseline != origin.baseline:
            raise ManagedInstallError("receipt_check")
        _check_runtime_libraries(previous)
        if validate_candidate(previous, pool_config) != target.runtime:
            raise ManagedInstallError("receipt_check")
        yield BuildSwitch(None, origin, target, control, history), previous
        return

    plan = transition_plan()
    if int(plan.build.version.rsplit(".", 1)[1]) < int(origin.managed.version.rsplit(".", 1)[1]):
        raise ManagedInstallError("downgrade")
    with _staged_php(plan, archive) as candidate:
        runtime = configure_update_candidate(candidate, origin.build, origin.managed, plan, pool_config)
        if runtime.executables == origin.managed.executables:
            raise ManagedInstallError("same_build")
        artifact = plan.artifact.sha256
        receipt = _manifest(origin.baseline, runtime, artifact=artifact)
        ensure_managed_file(candidate / "transition.json", receipt, mode=0o600, uid=0, gid=0)
        target = MigratedBuild(BUILDS / _tree(candidate), origin.baseline, runtime, artifact)
        yield BuildSwitch(archive, origin, target, control, history), candidate


def review_build_switch(archive: Path | None, probe: WebProbe) -> BuildSwitch:
    """Review a pinned archive or, for an explicit rollback, the retained build."""
    with _review(archive, probe) as (change, _):
        return change


def _restart_and_verify(expected: Retirement) -> None:
    if expected.backup:
        service = _standalone()
    else:
        service = c_service(UNIT)
        service.systemdRestart()
        _check_override(True)
    if not service.restart():
        raise ManagedInstallError("service_start")
    actual = review_migrated_runtime(expected.probe)
    if actual != replace(expected, pid=actual.pid):
        raise ManagedInstallError("plan_changed")


def _switch(change: BuildSwitch, candidate: Path) -> None:
    origin, target = change.origin, change.target
    _publish_build(target.path, candidate)
    if (review_migrated_runtime(origin.probe) != origin or _control_snapshot(origin) != change.control
            or snapshot_managed_path(PREVIOUS) != change.history):
        raise ManagedInstallError("plan_changed")

    deployment = replace(origin, build=target.path, managed=target.runtime)
    touch_runtime_operation()
    try:
        publish_link(CURRENT, target.path)
        control = _state_data(deployment) if origin.backup else _override(target.path.name)
        ensure_managed_file(change.control.path, control, mode=change.control.mode, uid=0, gid=0)
        _restart_and_verify(deployment)
        history = {"schema": 1, "current": target.path.name, "previous": origin.build.name}
        ensure_managed_file(PREVIOUS, json.dumps(history, sort_keys=True).encode(), mode=0o600, uid=0, gid=0)
    except (Exception, KeyboardInterrupt) as failure:
        try:
            publish_link(CURRENT, origin.build)
            restore_managed_path(change.control)
            restore_managed_path(change.history)
            _restart_and_verify(origin)
        except (Exception, KeyboardInterrupt) as cleanup:
            raise ManagedInstallError("rollback_incomplete", SERVICE if origin.backup else UNIT) from cleanup
        reason = str(failure) if isinstance(failure, ManagedInstallError) else type(failure).__name__
        detail = failure.detail if isinstance(failure, ManagedInstallError) else ""
        raise ManagedInstallError("restored", f"{reason} {detail}".rstrip()) from failure


def apply_build_switch(reviewed: BuildSwitch) -> None:
    """Revalidate under the same lock as migration, package removal and recovery."""
    with retirement_lock():
        with _review(reviewed.archive, reviewed.origin.probe) as (fresh, candidate):
            if fresh != reviewed:
                raise ManagedInstallError("plan_changed")
            _switch(fresh, candidate)
