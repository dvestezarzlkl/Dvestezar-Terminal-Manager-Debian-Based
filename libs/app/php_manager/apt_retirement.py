"""Detach a verified migration from the distro service before removing packages."""

from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import re
import stat

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file, restore_managed_path,
    snapshot_managed_path,
)
from libs.JBLibs.systemdService import ServiceAction, c_service, run_service_action
from libs.app.runtime_lock import touch_runtime_operation

from .apt_archive import Archive, Packages, archive, check_removal, remove_packages, restore_packages
from .apt_review import read_apt_series
from .apt_runtime import APT_FPM, POOL_CONFIG, ROOT, Runtime, inspect_runtime
from .apt_transition import (
    BUILDS, DROPIN, FPM, INI, UNIT, Baseline, _configuration, _health, _override, _pointer,
    retirement_lock, review_transfer,
)
from .discovery import discover_php
from .fpm_service import _execution_config, validate_fpm_config
from .installation_usage import read_installation_usage
from .managed_health import WebProbe
from .managed_install import ManagedInstallError
from .managed_inventory import _protected
from .managed_revisions import fingerprint

SERVICE = "phpsys-apt82-fpm.service"
UNIT_FILE = DROPIN.parent.parent / SERVICE
STATE = ROOT / "retirement.json"
POOLS = ROOT / "fpm"
CONF = POOLS / "php-fpm.conf"
# Keep the package's maintainer scripts from starting another owner of the same sockets.
_INHIBIT = f"[Unit]\nConditionPathExists=!{STATE}\n".encode()


def retired() -> bool:
    return os.path.lexists(STATE)


def _unit() -> bytes:
    return (
        "[Unit]\nDescription=SysApps standalone PHP 8.2 FPM\nAfter=network.target\n\n"
        "[Service]\nType=notify\nRuntimeDirectory=phpsys-apt82\n"
        "ExecStartPre=/usr/bin/mkdir -p /run/php\n"
        f"ExecStart={FPM} --nodaemonize --fpm-config {CONF} -c {INI}\n"
        "ExecReload=/bin/kill -USR2 $MAINPID\nKillSignal=SIGQUIT\n"
        "TimeoutStartSec=20s\nTimeoutStopSec=20s\nRestart=on-failure\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    ).encode()


def _pools() -> tuple[tuple[str, bytes], ...]:
    """Only import the stock pool include and root-owned regular configuration files."""
    main = snapshot_managed_path(POOL_CONFIG).data
    main, count = re.subn(rb"(?m)^[ \t]*include\s*=\s*/etc/php/8\.2/fpm/pool\.d/\*\.conf[ \t]*$",
                          b"include=" + os.fsencode(POOLS / "pool.d/*.conf"), main)
    main = re.sub(rb"(?m)^[ \t]*pid\s*=.*$", b"pid=/run/phpsys-apt82/master.pid", main)
    main = re.sub(rb"(?m)^[ \t]*error_log\s*=.*$", b"error_log=syslog", main)
    files = [("php-fpm.conf", main)]
    for path in sorted(POOL_CONFIG.parent.glob("pool.d/*.conf")):
        if not re.fullmatch(r"[a-zA-Z0-9._-]+\.conf", path.name) or not _protected(path, stat.S_IFREG):
            raise ManagedInstallError("apt_config")
        files.append(("pool.d/" + path.name, snapshot_managed_path(path).data))
    if (len(files) == 1 or count != 1
            or sum(len(re.findall(rb"(?im)^\s*include\s*=", data)) for _, data in files) != 1
            or any(re.search(rb"(?m)^[^;\n]*?(?:/etc/php/8\.2/|/usr/lib/php/20220829/)", data)
                   for _, data in files)):
        raise ManagedInstallError("apt_config")
    return tuple(files)


def _save_pools() -> str:
    if os.path.lexists(POOLS):
        raise ManagedInstallError("occupied")
    files = _pools()
    ensure_managed_directory(POOLS, mode=0o700, uid=0, gid=0)
    ensure_managed_directory(POOLS / "pool.d", mode=0o700, uid=0, gid=0)
    for name, data in files:
        ensure_managed_file(POOLS / name, data, mode=0o600, uid=0, gid=0)
    if not validate_fpm_config(FPM, CONF, INI):
        raise ManagedInstallError("fpm_check")
    return fingerprint(POOLS, ("php-fpm.conf", "pool.d"))


def _unused() -> None:
    usage = next((row for row in read_installation_usage(discover_php())
                  if not row.installation.managed and row.installation.series == "8.2"), None)
    if (not usage or usage.ispconfig_webs_for("cgi") != 0 or usage.ispconfig_webs_for("fpm") != 0
            or usage.apache_vhosts or Path("/etc/apache2/conf-enabled/php8.2-cgi.conf").exists()
            or Path("/etc/apache2/conf-enabled/php8.2-fpm.conf").exists()
            or Path("/etc/apache2/mods-enabled/php8.2.load").exists()):
        raise ManagedInstallError("apt_in_use")
    for name in ("php", "php-cgi", "php-cgi-bin", "phpdbg", "php-fpm.sock"):
        link = Path("/etc/alternatives") / name
        if link.is_symlink() and "8.2" in link.resolve().name:
            raise ManagedInstallError("apt_default", name)


@dataclass(frozen=True)
class Retirement:
    """Identity of the running producer, the verified web and the exact recovery material."""

    build: Path
    baseline: Baseline
    managed: Runtime
    probe: WebProbe
    pid: int
    backup: Archive | None = None
    pools_hash: str = ""

    @property
    def packages(self) -> Packages:
        return self.baseline.packages


def _runtime(data: dict[str, object]) -> Runtime:
    def sequence(key: str) -> tuple[str, ...]:
        raw = data[key]
        if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
            raise ManagedInstallError("receipt_check")
        return tuple(raw)

    cli, fpm = sequence("executables")
    return Runtime(str(data["version"]), sequence("cli"), sequence("fpm"), (cli, fpm))


def _read(probe: WebProbe) -> Retirement:
    """Load only the protected manifest in the current fingerprinted runtime."""
    build = _pointer()
    if not build or build.parent != BUILDS or not _protected(STATE, stat.S_IFREG):
        raise ManagedInstallError("receipt_check")
    try:
        state = json.loads(snapshot_managed_path(STATE).data)
        data = json.loads(snapshot_managed_path(build / "transition.json").data)
        if (state["build"] != build.name or data["unit"] != UNIT or data["schema"] != 1
                or state["pools"] != fingerprint(POOLS, ("php-fpm.conf", "pool.d"))):
            raise ManagedInstallError("receipt_check")
        base = data["baseline"]
        baseline = Baseline(
            _runtime(base["runtime"]), tuple((k, v) for k, v in base["packages"]),
            tuple((k, v) for k, v in base["config"]), tuple(base["sockets"]),
            None if base["websites"] is None else tuple(base["websites"]), base["apache"],
            base["enabled"], base["registration"],
        )
        saved = Archive(state["backup"], baseline.packages)
        saved.files()
        return Retirement(build, baseline, _runtime(data["managed"]), probe, 0, saved, state["pools"])
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise ManagedInstallError("receipt_check") from exc


def _write(path: Path, data: bytes, mode: int = 0o644) -> None:
    ensure_managed_file(path, data, uid=0, gid=0, mode=mode)


def _remove(path: Path) -> None:
    restore_managed_path(ManagedPathSnapshot(path, "missing"))


def _action(service: c_service, action: ServiceAction) -> None:
    if not run_service_action(service, action):
        raise ManagedInstallError("service_start", service.fullName)


def _standalone() -> c_service:
    service = c_service(SERVICE)
    status = service.status()
    if (not status or status.FragmentPath != str(UNIT_FILE) or snapshot_managed_path(UNIT_FILE).data != _unit()
            or _execution_config(status, FPM, CONF, INI) != (True, INI)
            or not validate_fpm_config(FPM, CONF, INI)):
        raise ManagedInstallError("runtime_state")
    return service


def _verified(change: Retirement) -> int:
    if (snapshot_managed_path(DROPIN).data != _INHIBIT or _pointer() != change.build
            or fingerprint(POOLS, ("php-fpm.conf", "pool.d")) != change.pools_hash):
        raise ManagedInstallError("receipt_check")
    return _health(_standalone(), change.baseline, change.managed, True, change.probe)


def verify_destination(probe: WebProbe | None) -> str:
    """Require a fresh, independent website test before a repository can be disabled."""
    if not probe:
        raise ManagedInstallError("probe_input")
    if retired():
        active = _read(probe)
        _verified(active)
        return active.build.name
    return review_transfer(None, probe).build.name


def review_retirement(probe: WebProbe, restore: bool) -> Retirement:
    """Confirm handover, usage and exact scope. A return works without an APT index or network."""
    if not probe or WebProbe.parse(probe.host + probe.path) != probe or retired() != restore:
        raise ManagedInstallError("plan_changed")
    if restore:
        current = _read(probe)
        if not read_apt_series("8.2").installed.items() <= dict(current.packages).items():
            raise ManagedInstallError("apt_package_set")
        return replace(current, pid=_verified(current))
    transfer = review_transfer(None, probe)
    _unused()
    if (os.path.lexists(POOLS) or os.path.lexists(UNIT_FILE) or c_service(SERVICE).exists()
            or any(os.path.lexists(Path(root) / (SERVICE + ".d"))
                   for root in ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system"))):
        raise ManagedInstallError("occupied")
    _pools()
    check_removal(transfer.baseline.packages)
    return Retirement(transfer.build, transfer.baseline, transfer.managed, probe, transfer.master)


def _run_as(service: c_service, start_at_boot: bool) -> None:
    if service.enabled() != start_at_boot:
        _action(service, ServiceAction.ENABLE if start_at_boot else ServiceAction.DISABLE)
    if not service.running():
        _action(service, ServiceAction.START)


def _stop(service: c_service) -> None:
    if service.running():
        _action(service, ServiceAction.STOP)
    if service.enabled():
        _action(service, ServiceAction.DISABLE)


def _detach(change: Retirement) -> None:
    original = c_service(UNIT)
    if snapshot_managed_path(DROPIN).data != _override(change.build.name):
        raise ManagedInstallError("plan_changed")
    _stop(original)
    _write(DROPIN, _INHIBIT)
    original.systemdRestart()
    _run_as(_standalone(), change.baseline.enabled)
    _verified(change)


def _cleanup(change: Retirement) -> None:
    """Remove only our unmodified files. Retain the package archive permanently."""
    if os.path.lexists(UNIT_FILE):
        if snapshot_managed_path(UNIT_FILE).data != _unit():
            raise ManagedInstallError("receipt_check")
        _remove(UNIT_FILE)
        c_service(UNIT).systemdRestart()
    if os.path.lexists(POOLS):
        if change.pools_hash and fingerprint(POOLS, ("php-fpm.conf", "pool.d")) != change.pools_hash:
            raise ManagedInstallError("receipt_check")
        for path in (CONF, *sorted((POOLS / "pool.d").glob("*.conf"))):
            if os.path.lexists(path):
                _remove(path)
        if (POOLS / "pool.d").is_dir():
            (POOLS / "pool.d").rmdir()
        POOLS.rmdir()
    if retired():
        _remove(STATE)


def _restore(change: Retirement, reinstall: bool) -> None:
    if reinstall:
        if not change.backup or snapshot_managed_path(DROPIN).data != _INHIBIT:
            raise ManagedInstallError("apt_archive")
        touch_runtime_operation()
        restore_packages(change.backup)
    c_service(SERVICE).systemdRestart()
    original = c_service(UNIT)
    status = original.status()
    if (not status or not status.FragmentPath
            or _configuration(Path(status.FragmentPath)) != change.baseline.config
            or inspect_runtime(None) != change.baseline.runtime
            or not validate_fpm_config(APT_FPM, POOL_CONFIG)):
        raise ManagedInstallError("apt_config")
    try:
        if os.path.lexists(UNIT_FILE):
            _stop(_standalone())
        _write(DROPIN, _override(change.build.name))
        original.systemdRestart()
        _run_as(original, change.baseline.enabled)
        recovered = review_transfer(None, change.probe)
        if recovered.build != change.build or recovered.baseline != change.baseline:
            raise ManagedInstallError("receipt_check")
    except (Exception, KeyboardInterrupt):
        if os.path.lexists(UNIT_FILE):
            _detach(change)
        raise
    _cleanup(change)


def _retire(change: Retirement) -> Archive:
    touch_runtime_operation()
    saved = archive(change.packages)
    if review_retirement(change.probe, False) != change:
        raise ManagedInstallError("plan_changed")
    change = replace(change, backup=saved)
    touched = removing = False
    try:
        change = replace(change, pools_hash=_save_pools())
        _write(UNIT_FILE, _unit())
        _write(STATE, json.dumps({
            "build": change.build.name, "backup": saved.digest, "pools": change.pools_hash,
        }, sort_keys=True).encode(), 0o600)
        touch_runtime_operation()
        touched = True
        _detach(change)
        touch_runtime_operation()
        removing = True
        remove_packages(saved)
        c_service(SERVICE).systemdRestart()
        _action(_standalone(), ServiceAction.RESTART)
        _verified(change)
        saved.files()
        return saved
    except (Exception, KeyboardInterrupt) as failure:
        try:
            if touched:
                _restore(change, removing)
            else:
                _cleanup(change)
        except (Exception, KeyboardInterrupt) as cleanup:
            raise ManagedInstallError("rollback_incomplete", str(saved.path)) from cleanup
        reason = str(failure) if isinstance(failure, ManagedInstallError) else type(failure).__name__
        raise ManagedInstallError("restored", reason) from failure


def apply_retirement(change: Retirement) -> Path:
    """Return the retained package list after a second, locked preflight and web verification."""
    with retirement_lock():
        if review_retirement(change.probe, change.backup is not None) != change:
            raise ManagedInstallError("plan_changed")
        if change.backup:
            _restore(change, True)
            return change.backup.path / "packages.tsv"
        return _retire(change).path / "packages.tsv"
