"""Reviewed, reversible updates of the installed managed PHP 8.2 runtime."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Iterator

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .discovery import discover_php
from .fpm_service import verify_fpm
from .installation_usage import read_installation_usage
from .managed_health import WebProbe, check_candidate, check_running
from .managed_install import (
    ManagedInstallError, ManagedInstallPlan, _check_cli, _check_runtime_libraries,
    _receipt, _staged_php, shared_opcache, target_managed, target_php82,
)
from .managed_inventory import ManagedPhp, _digest, read_managed_builds, runtime_root
from .managed_revisions import (
    BuildIdentity, Revision, convert_legacy, fingerprint, point_current, prepare_store, previous_revision,
    restore_legacy, revision,
)


@dataclass(frozen=True)
class ActiveRuntime:
    """Verified active runtime and the context needed to review a transition."""

    origin: Revision
    receipt: ManagedPathSnapshot
    service: c_service
    legacy: bool
    configuration: str
    unit_digest: str
    enabled: bool
    pid: int
    sockets: tuple[str, ...]
    websites: tuple[str, ...] | None
    apache: int | None


@dataclass(frozen=True)
class Change:
    plan: ManagedInstallPlan
    archive: Path | None
    probe: WebProbe | None
    origin: Revision
    target: Revision
    receipt: ManagedPathSnapshot
    legacy: bool
    configuration: str
    unit_digest: str
    enabled: bool
    pid: int
    sockets: tuple[str, ...]
    websites: tuple[str, ...] | None
    apache: int | None


def build_labels(build: ManagedPhp) -> tuple[BuildIdentity | None, BuildIdentity | None]:
    """Read both patch numbers for display. Apply rechecks the full receipt and runtime."""
    try:
        data = json.loads(snapshot_managed_path(build.receipt, max_file_bytes=8192).data)
        current = BuildIdentity.from_record(build, data)
        previous = data.get("previous")
        return current, None if previous is None else BuildIdentity.from_record(build, previous)
    except (OSError, ValueError, TypeError, ManagedFsError, ManagedInstallError):
        return None, None


@contextmanager
def _candidate(plan: ManagedInstallPlan, archive: Path | None,
               receipt: bytes) -> Iterator[tuple[Path, Revision]]:
    build = plan.build
    if archive is None:
        root, target = previous_revision(build, receipt)
        _check_runtime_libraries(root, shared_opcache(target.build))
        yield root, target
    else:
        with _staged_php(plan, archive) as root:
            yield root, revision(build, root, _receipt(plan, root))


def review_active(plan: ManagedInstallPlan, probe: WebProbe | None) -> ActiveRuntime:
    """Check receipt, actual FPM config, running binary, sockets and optional HTTP."""
    usage = next((row for row in read_installation_usage(discover_php())
                  if row.installation.managed and row.installation.series == plan.build.series), None)
    if usage is None:
        raise ManagedInstallError("receipt_check")
    receipt = snapshot_managed_path(plan.build.receipt, max_file_bytes=8192)
    current = BuildIdentity.from_record(plan.build, json.loads(receipt.data))
    build = current.build
    if usage.installation.builds != (build.version,):
        raise ManagedInstallError("receipt_check")
    verified = verify_fpm(usage.installation, build.unit)
    if (verified is None or verified.ini != build.prefix / "etc/php.ini"
            or not verified.service.running(verified.status) or not verified.validate_config()):
        raise ManagedInstallError("runtime_state")
    root = runtime_root(build, current.identity)
    legacy = root == build.prefix
    origin = revision(build, root, receipt.data, stored=not legacy)
    configuration = fingerprint(build.prefix, ("etc",))
    unit_digest = _digest(build.unit_file)
    enabled = verified.service.enabled(verified.status)
    sites = usage.assigned_websites("fpm")
    websites = None if sites is None else tuple(sorted(site.domain for site in sites if site.active))
    sockets = tuple(sorted(usage.installation.sockets | {str(build.socket)}))
    pid = check_running(origin, verified.service, enabled, sockets, probe)
    touch_runtime_operation()
    return ActiveRuntime(
        origin, receipt, verified.service, legacy, configuration, unit_digest,
        enabled, pid, sockets, websites, usage.apache_vhosts,
    )


@contextmanager
def _review(
    archive: Path | None, probe: WebProbe | None, series: str = "8.2",
) -> Iterator[tuple[Change, Path, c_service]]:
    plan = target_php82() if series == "8.2" else target_managed(series)
    live = review_active(plan, probe)
    with _candidate(plan, archive, live.receipt.data) as (candidate, target):
        if target.identity == live.origin.identity:
            raise ManagedInstallError("same_build")
        if archive is not None and target.patch < live.origin.patch:
            raise ManagedInstallError("downgrade")
        for item in (live.origin, target):
            if json.loads(item.receipt).get("target", plan.artifact.target) != plan.artifact.target:
                raise ManagedInstallError("platform")
        check_candidate(target, candidate)
        yield Change(
            plan, archive, probe, live.origin, target, live.receipt, live.legacy, live.configuration,
            live.unit_digest, live.enabled, live.pid, live.sockets, live.websites, live.apache,
        ), candidate, live.service


def review_change(archive: Path | None, probe: WebProbe | None, *, series: str = "8.2") -> Change:
    """An absent archive means the saved rollback target. Never interpret a cancelled picker here."""
    with _review(archive, probe, series) as (review, _, _service):
        return review


def _check_config(change: Change) -> None:
    build = change.origin.build
    if (fingerprint(build.prefix, ("etc",)) != change.configuration
            or _digest(build.unit_file) != change.unit_digest):
        raise ManagedInstallError("plan_changed")


def _restart_and_check(change: Change, service: c_service, expected: Revision) -> None:
    build = expected.build
    _check_config(change)
    runtime = runtime_root(build, expected.identity)
    revision(build, runtime, expected.receipt, stored=True)
    _check_cli(expected, build.prefix)
    if not service.restart():
        raise ManagedInstallError("service_start")
    check_running(expected, service, change.enabled, change.sockets, change.probe)


def _switch(change: Change, candidate: Path, service: c_service) -> None:
    build = change.origin.build
    prepare_store(build, candidate, change.target)
    _check_config(change)
    if (snapshot_managed_path(build.receipt) != change.receipt
            or check_running(change.origin, service, change.enabled, change.sockets, None) != change.pid):
        raise ManagedInstallError("plan_changed")
    if change.legacy:
        convert_legacy(build, change.origin)
    try:
        touch_runtime_operation()
        point_current(build, change.target)
        _restart_and_check(change, service, change.target)
        ensure_managed_file(build.receipt, change.target.activate(change.origin), mode=0o600, uid=0, gid=0)
        if change.target.build not in read_managed_builds():
            raise ManagedInstallError("receipt_check")
    except (Exception, KeyboardInterrupt) as failure:
        try:
            point_current(build, change.origin)
            if change.legacy:
                restore_legacy(build, change.origin)
            restore_managed_path(change.receipt)
            _restart_and_check(change, service, change.origin)
            if build not in read_managed_builds():
                raise ManagedInstallError("receipt_check")
        except (Exception, KeyboardInterrupt) as cleanup:
            raise ManagedInstallError("rollback_incomplete") from cleanup
        reason = str(failure) if isinstance(failure, ManagedInstallError) else type(failure).__name__
        detail = failure.detail if isinstance(failure, ManagedInstallError) else ""
        raise ManagedInstallError("restored", f"{change.origin.label} ({reason} {detail})".replace(" )", ")")) from failure


def apply_change(reviewed: Change) -> None:
    """Hold only a transient directory lock. Re-run the complete review after confirmation."""
    import fcntl

    series = reviewed.plan.build.series
    plan = target_php82() if series == "8.2" else target_managed(series)
    if plan != reviewed.plan:
        raise ManagedInstallError("plan_changed")
    fd = os.open(plan.build.receipt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with _review(reviewed.archive, reviewed.probe, series) as (fresh, candidate, service):
            if fresh != reviewed:
                raise ManagedInstallError("plan_changed")
            _switch(fresh, candidate, service)
    finally:
        os.close(fd)
