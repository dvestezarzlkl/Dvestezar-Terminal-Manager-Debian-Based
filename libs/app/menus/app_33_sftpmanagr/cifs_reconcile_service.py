from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

from libs.JBLibs.helper import getLogger
from libs.JBLibs.sftp.sambaPoint import smbHelp

log = getLogger("sftp_cifs_reconcile_service")

UNIT_DIR = Path("/etc/systemd/system")
SERVICE_NAME = "jb-sftp-cifs-reconcile.service"
MANAGED_MARKER = (
    "# Managed by SysApps SFTP CIFS reconcile. Edit through sys_apps, not manually.\n"
)
_APP_ROOT = Path(__file__).resolve().parents[4]


def _unit_path(path: Path, *, quoted: bool = False) -> str:
    value = str(path.resolve())
    if not value.startswith("/") or any(
        char in value for char in ("\n", "\r", '"', "%", "\\")
    ):
        raise ValueError("SysApps installation path cannot be used in a systemd unit.")
    return f'"{value}"' if quoted else value


def render_service(root: Path | None = None) -> str:
    root = _APP_ROOT if root is None else root
    runner = root / "run.sh"
    if not runner.is_file() or not os.access(runner, os.X_OK):
        raise FileNotFoundError(
            f"Executable SysApps runtime wrapper not found: {runner}"
        )

    directory = _unit_path(root)
    command = _unit_path(runner, quoted=True)
    return (
        MANAGED_MARKER
        + "[Unit]\n"
        + "Description=SysApps SFTP managed CIFS post-boot reconcile\n"
        + "Wants=network-online.target remote-fs.target\n"
        + "Requires=smbd.service\n"
        + "After=network-online.target smbd.service remote-fs.target\n"
        + "StartLimitIntervalSec=90\n"
        + "StartLimitBurst=6\n\n"
        + "[Service]\n"
        + "Type=oneshot\n"
        + "User=root\n"
        + "Group=root\n"
        + f"WorkingDirectory={directory}\n"
        + f"ExecStart={command} --sftp-cifs-reconcile\n"
        + "TimeoutStartSec=90s\n"
        + "Restart=on-failure\n"
        + "RestartSec=5s\n"
        + "NoNewPrivileges=true\n\n"
        + "[Install]\n"
        + "WantedBy=multi-user.target\n"
    )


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


def _atomic_write(path: Path, content: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(
        prefix=".jb-sftp-cifs-reconcile-",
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


def _run(
    args: list[str],
    *,
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _systemctl(*args: str) -> None:
    result = _run(["systemctl", *args])
    if result.returncode:
        detail = (result.stderr or result.stdout or "unknown error").strip()
        raise RuntimeError(
            f"systemctl {args[0]} failed: {detail[:500]}"
        )


def _is_enabled() -> bool:
    result = _run(["systemctl", "is-enabled", SERVICE_NAME], timeout=10)
    return result.returncode == 0


def _verify_unit(path: Path) -> None:
    result = _run(["systemd-analyze", "verify", str(path)], timeout=20)
    if result.returncode:
        detail = (result.stderr or result.stdout or "unknown error").strip()
        raise RuntimeError(
            f"systemd unit verification failed: {detail[:1000]}"
        )


def _restore(
    path: Path,
    previous: bytes | None,
    *,
    enabled: bool,
) -> None:
    if previous is None:
        if path.exists():
            path.unlink()
    else:
        _atomic_write(path, previous)

    _systemctl("daemon-reload")
    if previous is not None and enabled:
        _systemctl("enable", SERVICE_NAME)
    else:
        # Do not stop a running oneshot during rollback. We only restore
        # enablement for future boots.
        result = _run(["systemctl", "disable", SERVICE_NAME], timeout=20)
        if result.returncode not in (0, 1):
            detail = (result.stderr or result.stdout or "unknown error").strip()
            raise RuntimeError(
                f"systemctl disable rollback failed: {detail[:500]}"
            )


def sync_install(
    *,
    root: Path | None = None,
    unit_dir: Path | None = None,
) -> bool:
    """Install/enable the boot reconcile service iff managed CIFS are configured.

    The service is never started by this installer. Interactive Apply already
    owns live reconciliation; this unit is the independent boot/reboot path.
    """
    if os.geteuid() != 0:
        raise PermissionError("Managing the SFTP CIFS reconcile service requires root.")

    directory = UNIT_DIR if unit_dir is None else unit_dir
    service_path = directory / SERVICE_NAME
    configured = smbHelp.getConfiguredManagedCIFS()

    if not configured:
        if not service_path.exists():
            return False
        try:
            previous = _read_managed(service_path)
        except RuntimeError:
            log.warning(
                "Unmanaged %s exists but no managed CIFS are configured; leaving it untouched.",
                service_path,
            )
            return False
        if previous is None:
            return False

        if _is_enabled():
            _systemctl("disable", SERVICE_NAME)
        service_path.unlink()
        _systemctl("daemon-reload")
        log.info("Removed unused managed SFTP CIFS boot reconcile service.")
        return False

    if not directory.is_dir():
        raise RuntimeError(f"systemd unit directory does not exist: {directory}")

    previous = _read_managed(service_path)
    was_enabled = _is_enabled() if previous is not None else False
    desired = render_service(root).encode("utf-8")

    try:
        if previous != desired:
            _atomic_write(service_path, desired)
        _verify_unit(service_path)
        _systemctl("daemon-reload")
        _systemctl("enable", SERVICE_NAME)
        if not _is_enabled():
            raise RuntimeError(
                f"{SERVICE_NAME} is not enabled after systemctl enable."
            )
    except Exception:
        try:
            _restore(
                service_path,
                previous,
                enabled=was_enabled,
            )
        except Exception as restore_error:
            log.critical(
                "Failed to roll back SFTP CIFS reconcile service state: %s",
                restore_error,
            )
        raise

    log.info(
        "SFTP CIFS boot reconcile service is installed/enabled for %d managed mount(s).",
        len(configured),
    )
    return True


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args != ["--sync-install"]:
        print(
            "Usage: python -m libs.app.menus.app_33_sftpmanagr."
            "cifs_reconcile_service --sync-install",
            file=sys.stderr,
        )
        return 2
    try:
        sync_install()
    except Exception as exc:
        log.exception("Failed to synchronize SFTP CIFS boot reconcile service: %s", exc)
        print(
            f"Failed to synchronize SFTP CIFS boot reconcile service: {exc}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
