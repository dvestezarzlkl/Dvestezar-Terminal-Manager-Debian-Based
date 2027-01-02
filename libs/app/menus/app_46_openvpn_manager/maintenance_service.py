"""Install the approved OpenVPN renewal timer through shared managed files/systemd APIs."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from libs.JBLibs.managed_fs import ensure_managed_file, restore_managed_path, snapshot_managed_path
from libs.JBLibs.systemdService import c_service, c_timer

from .maintenance import POLICY_FILE, read_policy


UNIT = "jb-sysapps-openvpn-maintenance"
MARKER = "# Managed by SysApps OpenVPN maintenance v1\n"
APP_ROOT = Path(__file__).resolve().parents[4]


def unit_contents(root: Path) -> tuple[str, str]:
    value = str(root.resolve())
    if not value.startswith("/") or any(char in value for char in '\n\r"%\\'):
        raise ValueError("unsupported SysApps runtime path for systemd")
    service = (MARKER + "[Unit]\nDescription=SysApps OpenVPN CRL and server certificate renewal\n"
               "After=local-fs.target\n\n[Service]\nType=oneshot\nUser=root\nGroup=root\n"
               f'WorkingDirectory={value}\nExecStart="{value}/run.sh" --openvpn-maintain\n'
               "TimeoutStartSec=5min\nNoNewPrivileges=true\nUMask=0077\n")
    timer = (MARKER + "[Unit]\nDescription=Check approved OpenVPN renewal every hour\n\n"
             "[Timer]\nOnCalendar=hourly\nPersistent=true\nRandomizedDelaySec=60\nAccuracySec=30s\n"
             f"Unit={UNIT}.service\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def verify_unit_files(root: Path) -> None:
    """Use the installed systemd parser before any unit or enable-state mutation."""
    executable = shutil.which("systemd-analyze", path=os.defpath + ":/usr/sbin:/sbin")
    if executable is None:
        raise RuntimeError("systemd-analyze is required to verify the renewal timer")
    with tempfile.TemporaryDirectory(prefix="sysapps-openvpn-units-") as temporary:
        paths = []
        for extension, content in zip(("service", "timer"), unit_contents(root), strict=True):
            path = Path(temporary) / f"{UNIT}.{extension}"
            path.write_text(content, encoding="utf-8")
            paths.append(str(path))
        result = subprocess.run([executable, "verify", *paths], capture_output=True, text=True,
                                env={"PATH": os.defpath + ":/usr/sbin:/sbin", "LC_ALL": "C"}, timeout=30, check=False)
    if result.returncode:
        raise RuntimeError("systemd rejected the proposed OpenVPN renewal units")


def ensure_maintenance_timer(*, root: Path = APP_ROOT, unit_dir: Path = Path("/etc/systemd/system")) -> None:
    """Enable the common hourly timer after explicit per-instance renewal approval."""
    if os.geteuid() != 0:
        raise PermissionError("OpenVPN automatic renewal requires root")
    paths = (unit_dir / (UNIT + ".service"), unit_dir / (UNIT + ".timer"))
    before = tuple(snapshot_managed_path(path) for path in paths)
    for row in before:
        if row.kind != "missing" and (row.kind != "file" or row.uid != 0 or row.mode is None
                                      or row.mode & 0o022 or not row.data.startswith(MARKER.encode())):
            raise ValueError("refusing to replace an unmanaged OpenVPN renewal unit")
    verify_unit_files(root)
    service, timer = c_service(UNIT), c_timer(UNIT, checkService=False)
    was_enabled, was_running = timer.enabled(), timer.running()
    contents = tuple(value.encode() for value in unit_contents(root))
    try:
        for path, data in zip(paths, contents, strict=True):
            ensure_managed_file(path, data, mode=0o644)
        service.systemdRestart()
        timer = c_timer(UNIT, checkService=False)
        if not timer.enable(True) or not timer.enabled() or not timer.running():
            raise RuntimeError("OpenVPN renewal timer activation did not verify")
    except Exception:
        if not was_enabled:
            timer.disable(False)
        if not was_running:
            timer.stop()
        for row, data in zip(reversed(before), reversed(contents), strict=True):
            actual = snapshot_managed_path(row.path)
            if actual.kind == "file" and actual.data == data:
                restore_managed_path(row)
        service.systemdRestart()
        raise


def sync_install() -> None:
    """Update installs a timer only for an already-approved local managed authority."""
    keys = Path("/etc/openvpn/keys")
    if not keys.is_dir() or keys.is_symlink():
        return
    policies = tuple(keys.glob("*/" + POLICY_FILE))
    if len(policies) > 1024:
        raise ValueError("too many OpenVPN authorities")
    enabled = False
    for path in policies:
        try:
            enabled |= (path.parent / ".sysapps-authority.json").is_file() and read_policy(path.parent).enabled
        except (ValueError, RuntimeError, OSError):
            print("OpenVPN: neplatná politika automatické obnovy, ověřte menu serveru.", file=sys.stderr)
    if enabled:
        try:
            ensure_maintenance_timer()
        except (ValueError, RuntimeError, OSError):
            print("OpenVPN: časovač automatické obnovy nebyl ověřen, ověřte menu serveru.", file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1:] != ["--sync-install"]:
        raise SystemExit(2)
    sync_install()
