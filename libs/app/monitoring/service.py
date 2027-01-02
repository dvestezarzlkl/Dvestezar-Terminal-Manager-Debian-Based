"""Explicit local monitoring opt-in, using JBLibs managed files and services.

Setup only refreshes an already installed collector. It never enables monitoring
on another host or changes an agent, Hub scheduler, Samba or Node-RED service.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from libs.JBLibs.managed_fs import ensure_managed_file, restore_managed_path, snapshot_managed_path
from libs.JBLibs.systemdService import c_service, c_timer

UNIT = "jb-sysapps-status"
MARKER = "# Managed by SysApps read-only monitoring v1\n"
APP_ROOT = Path(__file__).resolve().parents[3]
UNIT_DIR = Path("/etc/systemd/system")


def unit_contents(root: Path = APP_ROOT) -> tuple[str, str]:
    """Render the single local collector; no agent scripts or sudoers needed."""
    value = str(root.resolve())
    if not value.startswith("/") or any(char in value for char in '\n\r"%\\'):
        raise ValueError("unsupported runtime path")
    service = (MARKER + "[Unit]\nDescription=SysApps read-only monitoring snapshot\n"
               "After=local-fs.target\n\n[Service]\nType=oneshot\nUser=root\nGroup=root\n"
               f'WorkingDirectory={value}\nExecStart="{value}/venv310/bin/python" -m libs.app.cli status --write-cache\n'
               "Environment=PYTHONDONTWRITEBYTECODE=1\nTimeoutStartSec=40s\nKillMode=control-group\n"
               "NoNewPrivileges=true\nProtectSystem=strict\nProtectHome=read-only\nPrivateTmp=true\n"
               "ReadWritePaths=/var/lib/sysapps-monitoring /var/log/jb_sys_apps\nUMask=0077\n")
    timer = (MARKER + "[Unit]\nDescription=Refresh SysApps monitoring every minute\n\n"
             "[Timer]\nOnCalendar=*-*-* *:*:00\nAccuracySec=1s\nPersistent=true\n"
             f"Unit={UNIT}.service\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def enable(*, root: Path = APP_ROOT, unit_dir: Path = UNIT_DIR, activate: bool = True) -> None:
    """Verify/install own units atomically, roll back files and timer on failure.

    ``activate=False`` is the setup path: it preserves local disabled/running
    choices and only refreshes definitions. Explicit status --enable opts in.
    """
    if os.geteuid() != 0:
        raise PermissionError("monitoring activation requires root")
    paths = (unit_dir / (UNIT + ".service"), unit_dir / (UNIT + ".timer"))
    previous = tuple(snapshot_managed_path(path) for path in paths)
    for row in previous:
        if row.kind != "missing" and (row.kind != "file" or row.uid != 0 or row.mode is None
                                      or row.mode & 0o022 or not row.data.startswith(MARKER.encode())):
            raise ValueError("refusing unmanaged monitoring unit")
    contents = unit_contents(root)
    with tempfile.TemporaryDirectory(prefix="sysapps-status-units-") as temporary:
        proposed = []
        for path, content in zip(paths, contents, strict=True):
            target = Path(temporary) / path.name
            target.write_text(content, encoding="utf-8")
            proposed.append(str(target))
        result = subprocess.run(["systemd-analyze", "verify", *proposed], capture_output=True,
                                timeout=15, check=False)
        if result.returncode:
            raise RuntimeError("systemd rejected monitoring units")
    service, timer = c_service(UNIT), c_timer(UNIT, checkService=False)
    enabled, running = bool(timer.enabled()), timer.running()
    try:
        for path, content in zip(paths, contents, strict=True):
            ensure_managed_file(path, content.encode(), mode=0o644, uid=0, gid=0)
        service.systemdRestart()
        timer = c_timer(UNIT, checkService=False)
        if activate and (not timer.enable(True) or not timer.enabled() or not timer.running()):
            raise RuntimeError("monitoring timer activation failed")
    except Exception:
        if not running:
            timer.stop()
        if not enabled:
            timer.disable()
        for row, proposed in zip(reversed(previous), reversed(contents), strict=True):
            actual = snapshot_managed_path(row.path)
            if actual.kind == "file" and actual.data == proposed.encode():
                restore_managed_path(row)
            elif actual != row:
                raise RuntimeError("monitoring unit changed during rollback")
        service.systemdRestart()
        raise


def disable() -> None:
    """Stop only the timer. A running read-only collection may finish safely."""
    timer = c_timer(UNIT, checkService=False)
    if timer.ok and (not timer.stop() or not timer.disable() or timer.running() or timer.enabled()):
        raise RuntimeError("monitoring timer stop did not verify")


def sync_install() -> None:
    """Update definitions of an existing local installation without enabling it."""
    path = UNIT_DIR / (UNIT + ".service")
    if path.exists():
        enable(activate=False)


if __name__ == "__main__":
    if sys.argv[1:] != ["--sync-install"]:
        raise SystemExit(2)
    sync_install()
