"""Review and remove one independently managed PHP slot."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

import psutil

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file, restore_managed_path,
    snapshot_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .apache_handlers import read_apache_references
from .discovery import _pool_listen_endpoint, detect_ispconfig
from .fpm_service import _execution_config
from .ispconfig_registration import read_assigned_websites, read_registrations
from .managed_jailkit import sync_slot
from .managed_install import ManagedInstallError, _check_destination, _unit_content, managed_slot_lock
from .managed_inventory import ManagedPhp, _protected, read_managed_builds, runtime_root
from .managed_revisions import BuildIdentity, _sync, fingerprint, previous_revision, revision


@dataclass(frozen=True)
class RemovalBlocker:
    code: str
    detail: str = ""


@dataclass(frozen=True)
class Removal:
    """Reviewed ownership, service state and observed consumers of one receipt."""

    origin: BuildIdentity
    unit: ManagedPathSnapshot
    receipt: ManagedPathSnapshot
    configuration: str
    service_state: str
    enabled: bool
    pid: int
    pools: tuple[Path, ...]
    registrations: tuple[int, ...]
    websites: tuple[str, ...]
    previous: BuildIdentity | None
    blockers: tuple[RemovalBlocker, ...]

    @property
    def backup_directory(self) -> Path:
        return self.origin.build.prefix.parent / ".removed"


def _under(candidate: str, paths: tuple[Path, ...]) -> bool:
    path = Path(candidate)
    if not path.is_absolute():
        return False
    canonical = path.resolve()
    return any(canonical.is_relative_to(root) for root in paths)


def _panel_usage(build: ManagedPhp) -> tuple[tuple[int, ...], tuple[str, ...], tuple[RemovalBlocker, ...]]:
    detected = detect_ispconfig()["state"]
    if detected == "confirmed-absent":
        return (), (), ()
    records = read_registrations() if detected == "confirmed-present" else None
    if records is None:
        return (), (), (RemovalBlocker("ispconfig_unverified"),)
    paths = (build.prefix, build.store, build.socket.parent)
    record_ids: list[int] = []
    sites: set[str] = set()
    blockers: list[RemovalBlocker] = []
    for row in records:
        service = Path(row.values.get("php_fpm_init_script", "")).name.removesuffix(".service")
        if service != build.unit_file.stem and not any(
            _under(value, paths) for key, value in row.values.items() if key != "php_fpm_init_script"
        ):
            continue
        record_ids.append(row.record_id)
        for mode in ("fpm", "cgi"):
            assigned = read_assigned_websites(row, mode)
            if assigned is None:
                blockers.append(RemovalBlocker("websites_unverified", f"#{row.record_id} ({mode.upper()})"))
            else:
                sites.update(site.domain for site in assigned)
        if row.web_count:
            blockers.append(RemovalBlocker("ispconfig_webs", f"#{row.record_id} ({row.web_count})"))
    if record_ids:
        blockers.append(RemovalBlocker("ispconfig_registered", ", ".join(f"#{id}" for id in record_ids)))
    return tuple(record_ids), tuple(sorted(sites)), tuple(blockers)


def _processes(build: ManagedPhp, fpm_pid: int) -> tuple[RemovalBlocker, ...]:
    paths = (build.prefix, build.store)
    consumers = []
    for process in psutil.process_iter(("pid", "ppid", "exe"), ad_value=None):
        info = process.info
        executable = info["exe"]
        if executable and _under(executable.removesuffix(" (deleted)"), paths):
            if fpm_pid and fpm_pid in (info["pid"], info["ppid"]) and Path(executable).name == "php-fpm":
                continue
            consumers.append(str(info["pid"]))
    return tuple(RemovalBlocker("process_in_use", pid) for pid in consumers)


def _local_usage(build: ManagedPhp, pid: int) -> tuple[RemovalBlocker, ...]:
    paths = (build.prefix, build.store, build.socket.parent)
    blockers = list(_processes(build, pid))
    aliases = {"/usr/bin/php", "/usr/local/bin/php", shutil.which("php") or ""}
    for alias in sorted(aliases):
        if _under(alias, paths):
            blockers.append(RemovalBlocker("cli_in_use", alias))
    apache = read_apache_references(paths)
    if apache is None:
        blockers.append(RemovalBlocker("apache_unverified"))
    else:
        blockers.extend(RemovalBlocker("apache_in_use", path) for path in apache)
    for name in ("nginx", "lighttpd", "caddy"):
        if (Path("/usr/sbin") / name).is_file() or (Path("/usr/bin") / name).is_file():
            service = c_service(name)
            if service.unit and (service.running() or service.enabled()):
                blockers.append(RemovalBlocker("webserver_unverified", name))
    return tuple(blockers)


def review_removal(series: str) -> Removal:
    """Read an exact managed receipt and report all known reasons removal is unsafe."""
    if os.name != "posix" or os.geteuid() != 0:
        raise ManagedInstallError("root_required")
    build = next((build for build in read_managed_builds() if build.series == series), None)
    if build is None:
        raise ManagedInstallError("receipt_check", series)
    saved_receipt = snapshot_managed_path(build.receipt, max_file_bytes=8192)
    if saved_receipt.kind != "file" or saved_receipt.uid != 0 or saved_receipt.mode != 0o600:
        raise ManagedInstallError("receipt_check", series)
    data = json.loads(saved_receipt.data)
    current = BuildIdentity.from_record(build, data)
    root = runtime_root(build, current.identity)
    origin = revision(build, root, saved_receipt.data, stored=root != build.prefix).reference
    previous = previous_revision(build, saved_receipt.data)[1].reference if "previous" in data else None

    unit = snapshot_managed_path(build.unit_file, max_file_bytes=8192)
    service = c_service(build.unit)
    status = service.status()
    etc = build.prefix / "etc"
    ini = etc / "php.ini"
    config = etc / "php-fpm.conf"
    pools = tuple(sorted((etc / "php-fpm.d").glob("*.conf")))
    core_pool = etc / "php-fpm.d" / "www.conf"
    listener = _pool_listen_endpoint(core_pool.read_text(encoding="utf-8"))
    includes = [line.partition("=")[2].strip() for line in config.read_text(encoding="utf-8").splitlines()
                if line.partition("=")[0].strip().lower() == "include"]
    registrations, websites, panel_blockers = _panel_usage(build)
    blockers = list(panel_blockers)
    pid = status.MainPID if status is not None else 0
    active = status.ActiveState if status is not None else "unknown"
    enabled = service.enabled(status) if status is not None else False
    if (unit.kind != "file" or unit.uid != 0 or unit.data != _unit_content(build)
            or status is None or status.LoadState != "loaded" or status.Id != build.unit
            or status.FragmentPath != str(build.unit_file)
            or _execution_config(status, build.prefix / "sbin/php-fpm", config, ini) != (True, ini)
            or active not in {"active", "inactive", "failed"} or (active == "active") != bool(pid)):
        blockers.append(RemovalBlocker("service_unverified", build.unit))
    for directory in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"):
        overrides = Path(directory) / (build.unit + ".d")
        if overrides.is_dir() and any(overrides.glob("*.conf")):
            blockers.append(RemovalBlocker("service_unverified", str(overrides)))
    if pid:
        try:
            if not (root / "sbin/php-fpm").samefile(f"/proc/{pid}/exe"):
                blockers.append(RemovalBlocker("service_unverified", f"PID {pid}"))
        except OSError:
            blockers.append(RemovalBlocker("service_unverified", f"PID {pid}"))
    if (includes != [str(etc / "php-fpm.d" / "*.conf")] or
            listener.get("kind") != "unix_socket" or listener.get("path") != str(build.socket)):
        blockers.append(RemovalBlocker("pools_unverified", str(config)))
    blockers.extend(RemovalBlocker("other_pool", str(pool)) for pool in pools if pool != core_pool)
    blockers.extend(_local_usage(build, pid))
    return Removal(origin, unit, saved_receipt, fingerprint(build.prefix, ("etc",)), active, enabled, pid,
                   pools, registrations, websites, previous, tuple(blockers))


def _restore(review: Removal, service: c_service, moved: Path) -> None:
    build = review.origin.build
    if moved.exists():
        if os.path.lexists(build.prefix):
            raise ManagedInstallError("rollback_incomplete", str(moved.parent))
        moved.rename(build.prefix)
    restore_managed_path(review.unit)
    restore_managed_path(review.receipt)
    service.systemdRestart()
    if review.enabled and not service.enable():
        raise ManagedInstallError("rollback_incomplete", str(moved.parent))
    if review.service_state == "active" and not service.start():
        raise ManagedInstallError("rollback_incomplete", str(moved.parent))


def apply_removal(reviewed: Removal) -> Path:
    """Recheck usage under the slot lock, then retire the exact unit and active paths."""
    build = reviewed.origin.build
    if reviewed.blockers:
        raise ManagedInstallError("removal_blocked")
    with managed_slot_lock(build):
        if review_removal(build.series) != reviewed:
            raise ManagedInstallError("plan_changed")
        base = reviewed.backup_directory
        if not os.path.lexists(base):
            ensure_managed_directory(base, mode=0o700, uid=0, gid=0)
        if not _protected(base, stat.S_IFDIR) or stat.S_IMODE(base.stat().st_mode) != 0o700:
            raise ManagedInstallError("unsafe_directory", str(base))
        archive = Path(tempfile.mkdtemp(prefix=f"php-{build.series}-{reviewed.origin.identity[:12]}-", dir=base))
        moved = archive / build.prefix.name
        service = c_service(build.unit)
        try:
            ensure_managed_file(archive / build.receipt.name, reviewed.receipt.data, mode=0o600, uid=0, gid=0)
            ensure_managed_file(archive / build.unit, reviewed.unit.data, mode=0o600, uid=0, gid=0)
            if reviewed.service_state == "active":
                service.stop()
            status = service.status()
            if status is None or status.ActiveState not in {"inactive", "failed"} or status.MainPID:
                raise ManagedInstallError("service_stop", build.unit)
            if not service.disable() or not service.resetFailed():
                raise ManagedInstallError("service_disable", build.unit)
            if os.path.lexists(build.socket.parent) or _processes(build, 0):
                raise ManagedInstallError("removal_in_use", str(build.socket.parent))
            touch_runtime_operation()
            build.prefix.rename(moved)
            _sync(base)
            _sync(archive)
            _sync(build.prefix.parent)
            restore_managed_path(ManagedPathSnapshot(build.unit_file, "missing"))
            restore_managed_path(ManagedPathSnapshot(build.receipt, "missing"))
            service.systemdRestart()
            _check_destination(build)
            sync_slot(build, remove=True)
        except (Exception, KeyboardInterrupt) as failure:
            try:
                _restore(reviewed, service, moved)
                shutil.rmtree(archive)
            except (Exception, KeyboardInterrupt) as error:
                raise ManagedInstallError("rollback_incomplete", str(archive)) from error
            reason = str(failure) if isinstance(failure, ManagedInstallError) else type(failure).__name__
            raise ManagedInstallError("restored", reason) from failure
    return archive
