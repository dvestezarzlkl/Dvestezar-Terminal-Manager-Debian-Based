"""Managed base systemd timer; Hub cadence and release checks are separate jobs."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile

from .sync_policy import SYNC_MODES

UNIT_DIR = Path("/etc/systemd/system")
SERVICE_NAME = "jb-sysapps-hub.service"
MANUAL_SERVICE_NAME = "jb-sysapps-hub-manual.service"
TIMER_NAME = "jb-sysapps-hub.timer"
MANAGED_MARKER = "# Managed by SysApps Hub. Edit through sys_apps, not manually.\n"
_APP_ROOT = Path(__file__).resolve().parents[3]


def _unit_path(path: Path, *, quoted: bool = False) -> str:
    text = str(path.resolve())
    if not text.startswith("/") or any(ch in text for ch in ("\n", "\r", '"', "%", "\\")):
        raise ValueError("SysApps Hub installation path cannot be used in a systemd unit.")
    # WorkingDirectory takes a raw absolute path; only ExecStart accepts quoting.
    return f'"{text}"' if quoted else text


def render_units(root: Path | None = None) -> tuple[str, str]:
    root = _APP_ROOT if root is None else root
    runner = root / "run.sh"
    if not runner.is_file() or not os.access(runner, os.X_OK):
        raise FileNotFoundError(f"Executable SysApps runtime wrapper not found: {runner}")
    directory = _unit_path(root)
    command = _unit_path(runner, quoted=True)
    service = (
        MANAGED_MARKER
        + "[Unit]\n"
        + "Description=SysApps scheduler tick\n"
        + "Wants=network-online.target\n"
        + "After=network-online.target\n\n"
        + "[Service]\n"
        + "Type=oneshot\n"
        + "User=root\n"
        + "Group=root\n"
        + f"WorkingDirectory={directory}\n"
        + f"ExecStart={command} --scheduler-tick\n"
        + "TimeoutStartSec=25min\n"
    )
    timer = (
        MANAGED_MARKER
        + "[Unit]\n"
        + "Description=SysApps scheduler every 15 minutes\n\n"
        + "[Timer]\n"
        + "OnCalendar=*:0/15\n"
        + "AccuracySec=1min\n"
        + "RandomizedDelaySec=2min\n"
        + "Persistent=true\n"
        + f"Unit={SERVICE_NAME}\n\n"
        + "[Install]\n"
        + "WantedBy=timers.target\n"
    )
    return service, timer


def render_manual_unit(root: Path | None = None) -> str:
    """Explicit manual Hub-only service; it never installs releases."""
    service, _ = render_units(root)
    return (service.replace("SysApps scheduler tick", "SysApps manual Hub collection")
            .replace(" --scheduler-tick\n", " --hub-sync\n")
            .replace("TimeoutStartSec=25min\n", "TimeoutStartSec=10min\nNoNewPrivileges=true\n"))


def _read_managed(path: Path) -> bytes | None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to replace symlinked systemd unit: {path}")
    if not path.exists():
        return None
    if not path.is_file():
        raise RuntimeError(f"Not a regular systemd unit: {path}")
    content = path.read_bytes()
    if not content.startswith(MANAGED_MARKER.encode("utf-8")):
        raise RuntimeError(f"Refusing to replace unmanaged systemd unit: {path}")
    return content


def _atomic_unit_write(path: Path, content: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".jb-sysapps-hub-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _systemctl(*args: str) -> None:
    result = subprocess.run(
        ["systemctl", *args], capture_output=True, text=True, timeout=20, check=False
    )
    if result.returncode:
        detail = (result.stderr or result.stdout or "unknown error").strip()
        raise RuntimeError(f"systemctl {args[0]} failed: {detail[:500]}")


def _restore_units(backup: dict[Path, bytes | None]) -> None:
    for path, content in backup.items():
        if content is None:
            if path.exists():
                path.unlink()
        else:
            _atomic_unit_write(path, content)


def set_schedule(
    mode: str, *, root: Path | None = None, unit_dir: Path | None = None,
    update_check: bool | None = None
) -> None:
    """Apply OS-side schedule, then caller may persist HUB_SYNC_MODE.

    Config is never changed here. Existing non-SysApps units are not touched.
    """
    if mode not in SYNC_MODES:
        raise ValueError(f"Invalid SysApps Hub synchronization mode: {mode}")
    if os.geteuid() != 0:
        raise PermissionError("Managing SysApps Hub systemd timer requires root.")

    directory = UNIT_DIR if unit_dir is None else unit_dir
    service_path = directory / SERVICE_NAME
    timer_path = directory / TIMER_NAME
    if update_check is None:
        from libs.app import cfg
        update_check = cfg.SCHEDULER_UPDATE_CHECK is True
    if mode != "timer" and not update_check:
        # Hub OFF is not the same as disabling automatic release checks.
        if _read_managed(timer_path) is not None:
            _systemctl("disable", "--now", TIMER_NAME)
        return

    if not directory.is_dir():
        raise RuntimeError(f"systemd unit directory does not exist: {directory}")
    service, timer = render_units(root)
    manual_path = directory / MANUAL_SERVICE_NAME
    backup = {
        service_path: _read_managed(service_path),
        timer_path: _read_managed(timer_path),
        manual_path: _read_managed(manual_path),
    }
    updated = {
        service_path: service.encode("utf-8"),
        timer_path: timer.encode("utf-8"),
        manual_path: render_manual_unit(root).encode("utf-8"),
    }
    try:
        for path, data in updated.items():
            if backup[path] != data:
                _atomic_unit_write(path, data)
        _systemctl("daemon-reload")
        _systemctl("enable", "--now", TIMER_NAME)
    except Exception:
        if backup[timer_path] is None:
            try:
                # Disable first while the newly installed timer file still exists.
                _systemctl("disable", "--now", TIMER_NAME)
            except Exception:
                pass
        _restore_units(backup)
        try:
            _systemctl("daemon-reload")
        except Exception:
            # Preserve original setup error while retaining a useful journal.
            pass
        raise


def sync_install() -> int:
    """Setup hook; never starts the scheduler oneshot directly."""
    from libs.app import cfg
    from .sync_policy import effective_sync_mode
    if not Path("/run/systemd/system").is_dir():
        print("SysApps scheduler skipped: systemd is not running.")
        return 0
    try:
        cfg.load()
        old_mode = cfg.HUB_SYNC_MODE
        mode = effective_sync_mode()
        if not old_mode and mode == "startup":
            mode = "timer"
        set_schedule(mode)
        if not old_mode and mode == "timer":
            cfg.HUB_SYNC_MODE = mode
            try:
                cfg.save()
            except Exception:
                cfg.HUB_SYNC_MODE = old_mode
                set_schedule(effective_sync_mode())
                raise
        return 0
    except Exception:
        print("SysApps scheduler setup failed; existing unit ownership/config must be reviewed.")
        return 1


def timer_status() -> str:
    path = UNIT_DIR / TIMER_NAME
    if not path.is_file():
        return "not installed"
    try:
        result = subprocess.run(
            ["systemctl", "is-active", TIMER_NAME],
            capture_output=True, text=True, timeout=3, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    return result.stdout.strip() or "unavailable"


if __name__ == "__main__":
    import sys
    sys.exit(sync_install() if sys.argv[1:] == ["--sync-install"] else 2)
