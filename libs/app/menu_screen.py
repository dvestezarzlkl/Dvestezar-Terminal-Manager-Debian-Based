"""GNU Screen transport for the one flock-protected SysApps menu on Linux."""
from __future__ import annotations

from dataclasses import dataclass
import math
import os
from pathlib import Path
import stat
import sys
import time

from libs.JBLibs.c_menu import MenuIdleState
from libs.JBLibs.helper import getLogger
from typing import NoReturn

from libs.JBLibs.helper import loadLng
from libs.app.lng.default import TXT_SCREEN_HINT, TXT_SCREEN_MISSING, TXT_SCREEN_IDLE
from libs.app.runtime_lock import (
    LOCK_PATH, RuntimeLockOwner, _scheduled_owner, owner_still_matches,
    inspect_lock_owner, runtime_operation_active,
)


_SCREEN = Path("/usr/bin/screen")
_ROOT = Path(__file__).resolve().parents[2]
_RUNNER = _ROOT / "venv_run.py"
_RC = _ROOT / "assets/sysapps.screenrc"
_NAME = "sysapps"
DETACHED_IDLE_SECONDS = 15 * 60
log = getLogger(__name__)


@dataclass(frozen=True)
class ScreenTarget:
    name: str
    attached: bool
    inode: int


def _private_directory() -> Path:
    # Separate direct root logins from sudo operators even though both run
    # the application as root. The kernel login UID survives sudo and exec.
    audit_uid = int(Path("/proc/self/loginuid").read_text(encoding="ascii"))
    sudo_uid = int(os.environ.get("SUDO_UID", "0"))
    return Path(f"/run/jb-sysapps-screen-{audit_uid}-{sudo_uid}")


def _trusted_directory(directory: Path) -> bool:
    info = directory.lstat()
    return (
        stat.S_ISDIR(info.st_mode) and info.st_uid == 0
        and stat.S_IMODE(info.st_mode) == 0o700
    )


def _exec_screen(directory: Path, *args: str) -> NoReturn:
    env = dict(os.environ, SCREENDIR=str(directory), SYSSCREENRC="/dev/null", SCREENRC=str(_RC))
    os.execve(_SCREEN, [str(_SCREEN), "-c", str(_RC), *args], env)


def plain_terminal(args: list[str]) -> bool:
    """Only wrap the ordinary TTY menu. Respect an existing multiplexer."""
    return (
        args in ([], ["--local-settings"])
        and sys.stdin.isatty() and sys.stdout.isatty()
        and os.environ.get("TERM", "") not in ("", "dumb")
        and not os.environ.get("STY") and not os.environ.get("TMUX")
        and os.getuid() == os.geteuid() == 0
    )


def detached_idle_seconds() -> float:
    """Return the local timeout, using 15 minutes for invalid configuration."""
    from libs.app import cfg

    try:
        seconds = float(cfg.MENU_DETACHED_IDLE_SECONDS)
        if math.isfinite(seconds) and seconds >= 1:
            return seconds
    except (TypeError, ValueError):
        pass
    return float(DETACHED_IDLE_SECONDS)


def menu_hint() -> str | None:
    """Describe our own prefix only. An outer screen or tmux has its own bindings."""
    if os.environ.get("STY") == f"{os.getppid()}.{_NAME}":
        loadLng()
        return TXT_SCREEN_HINT + "\n" + TXT_SCREEN_IDLE.format(minutes=f"{detached_idle_seconds() / 60:g}")
    if not os.environ.get("STY") and not os.environ.get("TMUX"):
        loadLng()
        return TXT_SCREEN_MISSING
    return None


def launch(args: list[str]) -> None:
    """Replace the outer launcher. The menu takes its own flock inside Screen."""
    if not plain_terminal(args) or not _RC.is_file() or not os.access(_SCREEN, os.X_OK):
        return
    try:
        directory = _private_directory()
        directory.mkdir(mode=0o700, exist_ok=True)
        if _trusted_directory(directory):
            # The bootstrap lock is close-on-exec. Only the child which
            # reacquires it may enter the application, even on parallel starts.
            _exec_screen(directory, "-S", _NAME, "-t", "SysApps", sys.executable, str(_RUNNER), *args)
    except (OSError, ValueError):
        # Keep the existing lock and direct menu on minimal installations.
        return


def target(owner: RuntimeLockOwner, path: Path) -> ScreenTarget | None:
    """Bind the kernel lock holder to its actual Screen parent and private socket."""
    ident = owner.identity
    if ident.uid != 0 or ident.ppid <= 1 or _scheduled_owner(owner):
        return None
    try:
        directory = _private_directory()
        if not _trusted_directory(directory) or not _RC.is_file():
            return None
        parent = Path(f"/proc/{ident.ppid}")
        child = Path(f"/proc/{ident.pid}")
        if parent.stat().st_uid != 0 or not (parent / "exe").samefile(_SCREEN):
            return None
        argv = (child / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
        # The updater may activate the same Python via venv310 or the
        # staged runtime's absolute path. Verify the running executable.
        if not (child / "exe").samefile(sys.executable) or argv[1:2] != [os.fsencode(_RUNNER)]:
            return None
        if argv[2:] not in ([], [b"--local-settings"]):
            return None
        name = f"{ident.ppid}.{_NAME}"
        socket = (directory / name).lstat()
        mode = stat.S_IMODE(socket.st_mode)
        if not stat.S_ISSOCK(socket.st_mode) or socket.st_uid != 0 or mode not in (0o600, 0o700):
            return None
        if not owner_still_matches(owner, path):
            return None
        return ScreenTarget(name, mode == 0o700, socket.st_ino)
    except (OSError, ValueError):
        return None


class DetachedMenuIdle:
    """Allow a cooperative menu exit after continuous detached inactivity.

    The Screen socket and kernel lock are freshly checked. A terminal
    reattaching, an unsafe menu or a tracked operation resets the deadline.
    The input wait has its own age so finishing work starts a fresh interval.
    """

    def __init__(self, timeout_seconds: float | None = None) -> None:
        if timeout_seconds is None:
            timeout_seconds = detached_idle_seconds()
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.timeout_seconds = timeout_seconds
        self._detached_since: float | None = None

    def should_close(self, state: MenuIdleState) -> bool:
        from libs.app import cfg

        owner = inspect_lock_owner(LOCK_PATH)
        session = target(owner, LOCK_PATH) if owner is not None else None
        if (session is None or session.attached or runtime_operation_active()
                or cfg.has_unsaved_changes() or not state.safe_to_close):
            self._detached_since = None
            return False
        now = time.monotonic()
        if self._detached_since is None:
            self._detached_since = now
        if min(now - self._detached_since, state.idle_seconds) < self.timeout_seconds:
            return False
        if target(owner, LOCK_PATH) != session or runtime_operation_active():
            self._detached_since = None
            return False
        log.info("Closing detached idle menu after %.0f seconds", self.timeout_seconds)
        return True


def attach(owner: RuntimeLockOwner, path: Path, expected: ScreenTarget) -> None:
    """On success exec never returns. Never take over another display or create a shell."""
    if target(owner, path) != expected:
        return
    try:
        _exec_screen(_private_directory(), "-p", "0", "-x" if expected.attached else "-r", expected.name)
    except (OSError, ValueError):
        return
