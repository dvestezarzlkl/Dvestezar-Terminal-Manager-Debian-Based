"""Headless entry points into the PHP Manager runtime workflows."""

from dataclasses import asdict
from enum import Enum
from pathlib import Path

from libs.app.runtime_lock import RuntimeLockError, runtime_operation, try_acquire_interactive_lock

from . import apt_retirement, apt_update, managed_remove, managed_update
from .apt_runtime import CURRENT, Runtime
from .apt_transition import UNIT
from .managed_health import WebProbe
from .managed_install import ManagedInstallError, target_managed
from .managed_revisions import Revision


class Target(str, Enum):
    MANAGED = "managed"
    MIGRATED = "migrated"


class Operation(str, Enum):
    VERIFY = "verify"
    UPDATE = "update"
    ROLLBACK = "rollback"
    REMOVE = "remove"


def _managed_build(build: Revision) -> dict[str, object]:
    return {
        "id": build.identity,
        "version": build.build.version,
        "pinned_extensions": build.profile.extensions,
        "apcu": build.profile.apcu_version,
    }


def _migrated_build(
    build: Path, runtime: Runtime,
) -> dict[str, object]:
    return {
        "id": build.name,
        "version": runtime.version,
        "cli_sha256": runtime.executables[0],
        "fpm_sha256": runtime.executables[1],
        "cli_modules": runtime.cli,
        "fpm_modules": runtime.fpm,
    }


def _migrated(
    operation: Operation, archive: Path | None, probe: WebProbe, apply: bool,
) -> dict[str, object]:
    change = None
    if operation is Operation.VERIFY:
        active = apt_retirement.review_migrated_runtime(probe)
    else:
        change = apt_update.review_build_switch(archive, probe)
        active = change.origin
    detached = active.backup is not None
    result: dict[str, object] = {
        "current": _migrated_build(active.build, active.managed),
        "fpm_unit": apt_retirement.SERVICE if detached else UNIT,
        "fpm_pid": active.pid,
        "current_link": str(CURRENT),
        "sockets": active.baseline.sockets,
        "websites": None if detached else active.baseline.websites,
        "apache_vhosts": None if detached else active.baseline.apache,
        "apt_packages": 0 if detached else len(active.packages),
    }
    if change is not None:
        result["candidate"] = _migrated_build(change.target.path, change.target.runtime)
        if apply:
            apt_update.apply_build_switch(change)
    return result


def _managed(
    operation: Operation, archive: Path | None, probe: WebProbe | None, apply: bool, series: str,
) -> dict[str, object]:
    change = None
    if operation is Operation.VERIFY:
        active = managed_update.review_active(target_managed(series), probe)
    else:
        change = managed_update.review_change(archive, probe, series=series)
        active = change
    result: dict[str, object] = {
        "current": _managed_build(active.origin),
        "fpm_unit": active.origin.build.unit,
        "fpm_pid": active.pid,
        "current_link": str(active.origin.build.current),
        "sockets": active.sockets,
        "websites": active.websites,
        "apache_vhosts": active.apache,
    }
    if change is not None:
        result["candidate"] = _managed_build(change.target)
        if apply:
            managed_update.apply_change(change)
    return result


def _remove(series: str, apply: bool) -> dict[str, object]:
    removal = managed_remove.review_removal(series)
    build = removal.origin.build
    result: dict[str, object] = {
        "current": {"id": removal.origin.identity, "version": build.version},
        "prefix": str(build.prefix),
        "fpm_unit": build.unit,
        "unit_file": str(build.unit_file),
        "receipt": str(build.receipt),
        "config_dir": str(build.prefix / "etc"),
        "pools": tuple(str(pool) for pool in removal.pools),
        "sockets": (str(build.socket),),
        "ispconfig_registrations": removal.registrations,
        "websites": removal.websites,
        "backup_directory": str(removal.backup_directory),
        "retained_revision": removal.previous.label if removal.previous else None,
        "blockers": [asdict(blocker) for blocker in removal.blockers],
    }
    if removal.blockers:
        result["status"] = "blocked"
    elif apply:
        result["backup"] = str(managed_remove.apply_removal(removal))
        result["removed"] = result.pop("current")
    return result


def run(
    operation: Operation, target: Target, *,
    archive: Path | None = None, endpoint: str = "", apply: bool = False, series: str = "8.2",
) -> dict[str, object]:
    """Run a local review or the same guarded Apply used by the terminal menu."""
    if (operation is Operation.UPDATE) != (archive is not None) or (apply and operation is Operation.VERIFY):
        raise ManagedInstallError("invalid_operation")
    if operation is Operation.REMOVE and (target is not Target.MANAGED or endpoint):
        raise ManagedInstallError("invalid_operation")
    probe = WebProbe.parse(endpoint)
    if target is Target.MIGRATED and probe is None:
        raise ManagedInstallError("probe_input")
    lock = None
    if apply:
        # Keep a scheduled SysApps Update or an interactive menu out of this switch.
        try:
            lock, _ = try_acquire_interactive_lock()
        except RuntimeLockError as error:
            raise ManagedInstallError("runtime_lock") from error
        if lock is None:
            raise ManagedInstallError("runtime_busy")
    try:
        with runtime_operation("php_cli_" + operation.value):
            if operation is Operation.REMOVE:
                result = _remove(series, apply)
            elif target is Target.MIGRATED:
                assert probe is not None
                result = _migrated(operation, archive, probe, apply)
            else:
                result = _managed(operation, archive, probe, apply, series)
        if apply and operation is not Operation.REMOVE:
            # Backends complete the health checks before returning from Apply.
            result["previous"] = result.pop("current")
            result["current"] = result.pop("candidate")
            result.pop("fpm_pid")
        return {
            "schema": "phpsys-lifecycle/v1",
            "operation": operation.value,
            "target": target.value,
            "status": "verified" if operation is Operation.VERIFY else "applied" if apply else "preview",
            "web_probe": f"{probe.host}{probe.path}" if probe else None,
            **result,
        }
    finally:
        if lock is not None:
            lock.close()
