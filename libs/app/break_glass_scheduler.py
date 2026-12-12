"""Managed persistent systemd timer for offline break-glass expiry."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile


UNIT_DIR = Path("/etc/systemd/system")
SERVICE_NAME = "jb-sysapps-break-glass-expiry.service"
TIMER_NAME = "jb-sysapps-break-glass-expiry.timer"
MANAGED_MARKER = (
    "# Managed by SysApps Break-Glass. Edit through sys_apps, not manually.\n"
)
_APP_ROOT = Path(__file__).resolve().parents[2]


def _unit_path(path: Path, *, quoted: bool = False) -> str:
    text = str(path.resolve())
    if not text.startswith("/") or any(
        ch in text for ch in ("\n", "\r", '"', "%", "\\")
    ):
        raise ValueError(
            "SysApps installation path cannot be used in a systemd unit."
        )
    return f'"{text}"' if quoted else text


def render_units(root: Path | None = None) -> tuple[str, str]:
    root = _APP_ROOT if root is None else root
    runner = root / "run.sh"
    if not runner.is_file() or not os.access(runner, os.X_OK):
        raise FileNotFoundError(
            f"Executable SysApps runtime wrapper not found: {runner}"
        )
    directory = _unit_path(root)
    command = _unit_path(runner, quoted=True)
    service = (
        MANAGED_MARKER
        + "[Unit]\n"
        + "Description=SysApps break-glass offline TTL cleanup\n"
        + "After=local-fs.target\n\n"
        + "[Service]\n"
        + "Type=oneshot\n"
        + "User=root\n"
        + "Group=root\n"
        + f"WorkingDirectory={directory}\n"
        + f"ExecStart={command} --break-glass-expire\n"
        + "TimeoutStartSec=5min\n"
        + "NoNewPrivileges=true\n"
    )
    timer = (
        MANAGED_MARKER
        + "[Unit]\n"
        + "Description=Reconcile SysApps break-glass TTL offline\n\n"
        + "[Timer]\n"
        + "OnBootSec=15s\n"
        + "OnUnitInactiveSec=30s\n"
        + "AccuracySec=1s\n"
        + f"Unit={SERVICE_NAME}\n\n"
        + "[Install]\n"
        + "WantedBy=timers.target\n"
    )
    return service, timer


def _read_managed(path: Path) -> bytes | None:
    if path.is_symlink():
        raise RuntimeError(
            f"Refusing to replace symlinked systemd unit: {path}"
        )
    if not path.exists():
        return None
    if not path.is_file():
        raise RuntimeError(f"Not a regular systemd unit: {path}")
    content = path.read_bytes()
    if not content.startswith(MANAGED_MARKER.encode("utf-8")):
        raise RuntimeError(
            f"Refusing to replace unmanaged systemd unit: {path}"
        )
    return content


def _atomic_unit_write(path: Path, content: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(
        prefix=".jb-sysapps-break-glass-",
        dir=path.parent,
    )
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
        ["systemctl", *args],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if result.returncode:
        detail = (
            result.stderr or result.stdout or "unknown error"
        ).strip()
        raise RuntimeError(
            f"systemctl {args[0]} failed: {detail[:500]}"
        )


def _restore_units(backup: dict[Path, bytes | None]) -> None:
    for path, content in backup.items():
        if content is None:
            if path.exists():
                path.unlink()
        else:
            _atomic_unit_write(path, content)


def ensure_expiry_timer(
    *,
    root: Path | None = None,
    unit_dir: Path | None = None,
) -> None:
    """Install/repair and enable the offline expiry timer before grant Apply."""
    if os.geteuid() != 0:
        raise PermissionError(
            "Managing break-glass expiry timer requires root."
        )
    directory = UNIT_DIR if unit_dir is None else unit_dir
    if not directory.is_dir():
        raise RuntimeError(
            f"systemd unit directory does not exist: {directory}"
        )

    service_path = directory / SERVICE_NAME
    timer_path = directory / TIMER_NAME
    service, timer = render_units(root)
    backup = {
        service_path: _read_managed(service_path),
        timer_path: _read_managed(timer_path),
    }
    updated = {
        service_path: service.encode("utf-8"),
        timer_path: timer.encode("utf-8"),
    }
    changed = False
    try:
        for path, data in updated.items():
            if backup[path] != data:
                _atomic_unit_write(path, data)
                changed = True
        if changed:
            _systemctl("daemon-reload")
        _systemctl("enable", "--now", TIMER_NAME)
    except Exception:
        if backup[timer_path] is None:
            try:
                _systemctl("disable", "--now", TIMER_NAME)
            except Exception:
                pass
        _restore_units(backup)
        if changed:
            try:
                _systemctl("daemon-reload")
            except Exception:
                pass
        raise
