"""Guarded transfer of the entire APT FPM 8.2 service, with its pools unchanged."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Iterator

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file, restore_managed_path,
    snapshot_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .apt_review import read_apt_series
from .apt_runtime import (
    APT_CLI, APT_FPM, CONFIG, CURRENT, POOL_CONFIG, ROOT, Runtime, _ini_sources,
    configure_candidate, inspect_apcu_version, inspect_runtime, transition_plan,
)
from .discovery import discover_php
from .fpm_service import validate_fpm_config, verify_fpm
from .installation_usage import read_installation_usage
from .managed_health import WebProbe, _wait_socket
from .managed_install import ManagedInstallError, _staged_php
from .managed_inventory import _digest, _protected
from .managed_revisions import _sync, fingerprint, publish_link

UNIT = "php8.2-fpm.service"
DROPIN = Path("/etc/systemd/system") / (UNIT + ".d") / "80-sysapps-php82.conf"
BUILDS = ROOT / "builds"
DISTRIBUTION = ROOT / "distribution"
CLI = CURRENT / "bin/php"
FPM = CURRENT / "sbin/php-fpm"
INI = CURRENT / "fpm/php.ini"


def _override(identity: str) -> bytes:
    return (
        f"# SysApps PHP 8.2 {identity}\n[Service]\nExecStart=\n"
        f"ExecStart={FPM} --nodaemonize --fpm-config {POOL_CONFIG} -c {INI}\n"
    ).encode()


def transition_present() -> bool:
    """Also keep APT edits off if an interrupted transfer needs inspection."""
    return os.path.lexists(DROPIN) or (os.path.lexists(CURRENT) and (
        not CURRENT.is_symlink() or CURRENT.readlink() != DISTRIBUTION))


def _tree(path: Path) -> str:
    return fingerprint(path, tuple(sorted(entry.name for entry in path.iterdir())))


def _checked_build(path: Path) -> Path:
    if (path.parent != BUILDS or not re.fullmatch(r"[0-9a-f]{64}", path.name)
            or _tree(path) != path.name):
        raise ManagedInstallError("receipt_check")
    return path


def _pointer() -> Path | None:
    if os.path.lexists(ROOT) and not _protected(ROOT, stat.S_IFDIR):
        raise ManagedInstallError("unsafe_directory")
    if not os.path.lexists(CURRENT):
        return None
    if not CURRENT.is_symlink() or CURRENT.lstat().st_uid:
        raise ManagedInstallError("occupied")
    path = CURRENT.readlink()
    if path == DISTRIBUTION:
        link = path / "bin/php"
        if not _protected(link.parent, stat.S_IFDIR) or link.readlink() != APT_CLI:
            raise ManagedInstallError("apt_config")
    else:
        _checked_build(path)
    return path


def active_transition() -> Path:
    path = _pointer()
    if path is None or path == DISTRIBUTION or snapshot_managed_path(DROPIN).data != _override(path.name):
        raise ManagedInstallError("receipt_check")
    return path


def _check_service_configuration(unit: str, dropin: Path | None = None) -> None:
    """Reject extra drop-ins and pending daemon reloads before changing FPM."""
    expected = str(dropin) if dropin is not None else ""
    for key, value in (("DropInPaths", expected), ("NeedDaemonReload", "no")):
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", unit, "-p", key, "--value"],
            capture_output=True, check=False, timeout=8, text=True,
        )
        if result.returncode or result.stdout.strip() != value:
            raise ManagedInstallError("apt_override")


def _check_override(active: bool) -> None:
    _check_service_configuration(UNIT, DROPIN if active else None)
    if os.path.lexists(DROPIN.parent):
        if not _protected(DROPIN.parent, stat.S_IFDIR) or set(DROPIN.parent.glob("*.conf")) != (
                {DROPIN} if active else set()):
            raise ManagedInstallError("apt_override")


@dataclass(frozen=True)
class Baseline:
    runtime: Runtime
    packages: tuple[tuple[str, str], ...]
    config: tuple[tuple[str, str], ...]
    sockets: tuple[str, ...]
    websites: tuple[str, ...] | None
    apache: int | None
    enabled: bool
    registration: int | None


@dataclass(frozen=True)
class MigratedBuild:
    """One immutable runtime with the original APT baseline for a full return."""

    path: Path
    baseline: Baseline
    runtime: Runtime
    artifact: str

    @property
    def label(self) -> str:
        return f"{self.runtime.version} · {self.path.name[:12]}"


@dataclass(frozen=True)
class Transfer:
    archive: Path | None
    probe: WebProbe
    baseline: Baseline
    managed: Runtime
    build: Path
    previous: Path | None
    master: int

    @property
    def rollback(self) -> bool:
        return self.archive is None

    @property
    def destination(self) -> Runtime:
        return self.baseline.runtime if self.rollback else self.managed


def _configuration(fragment: Path) -> tuple[tuple[str, str], ...]:
    files = (fragment, POOL_CONFIG, *sorted((CONFIG / "fpm/pool.d").glob("*.conf")),
             *_ini_sources("cli"), *_ini_sources("fpm"))
    if not all(_protected(path.resolve(strict=True), stat.S_IFREG) for path in files):
        raise ManagedInstallError("apt_config")
    return tuple((str(path), _digest(path)) for path in files)


def _snapshot(active: bool) -> tuple[Baseline, c_service]:
    _check_override(active)
    usage = next((row for row in read_installation_usage(discover_php())
                  if not row.installation.managed and row.installation.series == "8.2"), None)
    if usage is None:
        raise ManagedInstallError("runtime_state")
    view = usage.installation
    verified = verify_fpm(view, UNIT)
    if (verified is None or verified.binary != (FPM if active else APT_FPM)
            or not verified.service.running(verified.status) or not verified.validate_config()
            or not validate_fpm_config(APT_FPM, POOL_CONFIG)
            or not view.sockets or len(view.sockets) != len(view.pools)):
        raise ManagedInstallError("runtime_state")
    packages = read_apt_series("8.2").installed
    if not {"php8.2-cli", "php8.2-fpm"} <= packages.keys():
        raise ManagedInstallError("apt_runtime")
    runtime = inspect_runtime(None)
    if view.builds != (runtime.version,):
        raise ManagedInstallError("apt_runtime")
    sites = usage.assigned_websites("fpm")
    if sites is None and usage.ispconfig_state != "confirmed-absent":
        raise ManagedInstallError("apt_sites")
    record = usage.registration.observed
    return Baseline(
        runtime, tuple(sorted(packages.items())), _configuration(Path(verified.status.FragmentPath)),
        tuple(sorted(view.sockets)), None if sites is None else tuple(sorted(site.domain for site in sites)),
        usage.apache_vhosts, verified.service.enabled(verified.status), record.record_id if record else None,
    ), verified.service


def _health(service: c_service, source: Baseline, expected: Runtime, managed: bool,
            probe: WebProbe) -> int:
    status = service.status()
    binary = FPM if managed else APT_FPM
    if (not status or not service.running(status) or status.MainPID <= 1
            or not binary.samefile(f"/proc/{status.MainPID}/exe")
            or service.enabled(status) != source.enabled
            or (not managed and CURRENT.is_symlink() and not CLI.samefile(APT_CLI))):
        raise ManagedInstallError("service_start")
    if inspect_runtime(CURRENT if managed else None, live=True) != expected:
        raise ManagedInstallError("apt_runtime")
    for path in source.sockets:
        _wait_socket(Path(path))
    probe.verify_runtime(expected.version, status.MainPID,
                         inspect_apcu_version(CURRENT) if managed else None, expected.fpm)
    return status.MainPID


def _manifest(source: Baseline, target: Runtime, *, artifact: str | None = None) -> bytes:
    """Serialize a new transfer or revalidate its original artifact identity."""
    if artifact is None:
        artifact = transition_plan().artifact.sha256
    if not isinstance(artifact, str) or not re.fullmatch(r"[0-9a-f]{64}", artifact):
        raise ManagedInstallError("receipt_check")
    return json.dumps({
        "schema": 1, "unit": UNIT, "artifact": artifact,
        "baseline": asdict(source), "managed": asdict(target),
    }, sort_keys=True, indent=2).encode()


def _load_manifest(build: Path) -> tuple[bytes, dict[str, object], str]:
    saved = snapshot_managed_path(build / "transition.json").data
    try:
        record = json.loads(saved)
        artifact = record["artifact"]
        if not isinstance(artifact, str) or not re.fullmatch(r"[0-9a-f]{64}", artifact):
            raise ValueError("Invalid recorded artifact identity")
    except (ValueError, KeyError, TypeError) as error:
        raise ManagedInstallError("receipt_check") from error
    return saved, record, artifact


def _read_saved_build(build: Path) -> MigratedBuild:
    """Decode the canonical manifest of a build already checked by fingerprint."""
    saved, record, artifact = _load_manifest(build)
    try:
        base = record["baseline"]
        if not isinstance(base, dict) or not isinstance(record["managed"], dict):
            raise TypeError("Invalid PHP migration manifest")
        baseline = Baseline(
            Runtime.from_record(base["runtime"]), tuple((k, v) for k, v in base["packages"]),
            tuple((k, v) for k, v in base["config"]), tuple(base["sockets"]),
            None if base["websites"] is None else tuple(base["websites"]), base["apache"],
            base["enabled"], base["registration"],
        )
        runtime = Runtime.from_record(record["managed"])
        if saved != _manifest(baseline, runtime, artifact=artifact):
            raise ManagedInstallError("receipt_check")
        return MigratedBuild(build, baseline, runtime, artifact)
    except (KeyError, TypeError, ValueError) as error:
        raise ManagedInstallError("receipt_check") from error


def _verify_saved_manifest(build: Path, source: Baseline, target: Runtime) -> None:
    """Check all current baseline and runtime fields without resolving a future pin."""
    saved, _, artifact = _load_manifest(build)
    if saved != _manifest(source, target, artifact=artifact):
        raise ManagedInstallError("plan_changed")

@contextmanager
def _review(archive: Path | None, probe: WebProbe) -> Iterator[tuple[Transfer, Path, c_service]]:
    if not isinstance(probe, WebProbe) or WebProbe.parse(probe.host + probe.path) != probe:
        raise ManagedInstallError("probe_input")
    previous = _pointer()
    active = archive is None
    if transition_present() != active:
        raise ManagedInstallError("plan_changed")
    source, service = _snapshot(active)
    touch_runtime_operation()
    if active:
        build = active_transition()
        target = inspect_runtime(CURRENT, live=True)
        _verify_saved_manifest(build, source, target)
        pid = _health(service, source, target, True, probe)
        yield Transfer(None, probe, source, target, build, previous, pid), build, service
        return
    plan = transition_plan()
    if (int(source.runtime.version.rsplit(".", 1)[1]) > int(plan.build.version.rsplit(".", 1)[1])):
        raise ManagedInstallError("downgrade")
    pid = _health(service, source, source.runtime, False, probe)
    assert archive is not None
    with _staged_php(plan, archive) as candidate:
        target = configure_candidate(candidate, source.runtime, plan)
        ensure_managed_file(candidate / "transition.json", _manifest(source, target), mode=0o600, uid=0, gid=0)
        build = BUILDS / _tree(candidate)
        yield Transfer(archive, probe, source, target, build, previous, pid), candidate, service


def review_transfer(archive: Path | None, probe: WebProbe) -> Transfer:
    with _review(archive, probe) as (reviewed, _, _service):
        return reviewed


def _directory(path: Path) -> None:
    if not os.path.lexists(path):
        ensure_managed_directory(path, mode=0o755, uid=0, gid=0)
    if not _protected(path, stat.S_IFDIR):
        raise ManagedInstallError("unsafe_directory")


def _prepare(change: Transfer, candidate: Path) -> None:
    for folder in (ROOT.parent, ROOT, BUILDS, DISTRIBUTION, DISTRIBUTION / "bin", DROPIN.parent):
        _directory(folder)
    link = DISTRIBUTION / "bin/php"
    if not os.path.lexists(link):
        link.symlink_to(APT_CLI)
    if not link.is_symlink() or link.readlink() != APT_CLI:
        raise ManagedInstallError("occupied")
    _publish_build(change.build, candidate)


def _publish_build(destination: Path, candidate: Path) -> None:
    """Store a staged tree without overwriting an existing revision."""
    if not os.path.lexists(destination):
        if (destination.parent != BUILDS or not re.fullmatch(r"[0-9a-f]{64}", destination.name)
                or _tree(candidate) != destination.name):
            raise ManagedInstallError("receipt_check")
        candidate.rename(destination)
        _sync(BUILDS)
    _checked_build(destination)


def _restart(service: c_service, change: Transfer, managed: bool) -> None:
    service.systemdRestart()
    _check_override(managed)
    if managed:
        if active_transition() != change.build:
            raise ManagedInstallError("receipt_check")
    if not service.restart():
        raise ManagedInstallError("service_start")
    _health(service, change.baseline, change.managed if managed else change.baseline.runtime,
            managed, change.probe)


def _switch(change: Transfer, candidate: Path, service: c_service) -> None:
    _prepare(change, candidate)
    touch_runtime_operation()
    saved = snapshot_managed_path(DROPIN)
    status = service.status()
    if (status is None or status.MainPID != change.master or _pointer() != change.previous
            or _configuration(Path(status.FragmentPath)) != change.baseline.config
            or (saved.data != _override(change.build.name) if change.rollback else saved.kind != "missing")):
        raise ManagedInstallError("plan_changed")
    _check_override(change.rollback)
    try:
        if change.rollback:
            restore_managed_path(ManagedPathSnapshot(DROPIN, "missing"))
            publish_link(CURRENT, DISTRIBUTION)
        else:
            publish_link(CURRENT, change.build)
            ensure_managed_file(DROPIN, _override(change.build.name), mode=0o644, uid=0, gid=0)
        _restart(service, change, not change.rollback)
    except (Exception, KeyboardInterrupt) as failure:
        try:
            if change.previous is None:
                if CURRENT.is_symlink() and CURRENT.readlink() == change.build:
                    CURRENT.unlink()
            else:
                publish_link(CURRENT, change.previous)
            restore_managed_path(saved)
            _restart(service, change, change.rollback)
        except (Exception, KeyboardInterrupt) as cleanup:
            raise ManagedInstallError("rollback_incomplete") from cleanup
        code = str(failure) if isinstance(failure, ManagedInstallError) else type(failure).__name__
        detail = failure.detail if isinstance(failure, ManagedInstallError) else ""
        raise ManagedInstallError("restored", f"{code} {detail}".rstrip()) from failure


@contextmanager
def retirement_lock() -> Iterator[None]:
    """Serialize APT cutover, PHP updates, retirement, source edits and recovery."""
    import fcntl

    # The lock must stay on the same inode when the distro configuration is removed.
    directory = ROOT.parent.parent
    if not _protected(directory, stat.S_IFDIR):
        raise ManagedInstallError("unsafe_directory")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def apply_transfer(reviewed: Transfer) -> None:
    """Rebuild the plan under the same transient lock as removal and recovery."""
    with retirement_lock():
        with _review(reviewed.archive, reviewed.probe) as (fresh, candidate, service):
            if fresh != reviewed:
                raise ManagedInstallError("plan_changed")
            _switch(fresh, candidate, service)
