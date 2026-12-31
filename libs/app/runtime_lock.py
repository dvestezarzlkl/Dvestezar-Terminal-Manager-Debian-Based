"""Interactive SysApps single-instance lock with diagnostics and guarded recovery.

The flock remains authoritative. Metadata in the lock file is diagnostic only.
Headless entry points bypass this module and keep their own synchronization locks.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import wraps
import fcntl
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import threading
import time
from typing import Callable, Iterator, TypeVar

from libs.app.lng.default import *


LOCK_PATH = Path("/tmp/jb_sys_apps.lock")
METADATA_VERSION = 1
RECENT_OPERATION_SECONDS = 300.0
SOFT_STOP_WAIT_SECONDS = 10.0

_F = TypeVar("_F", bound=Callable)
_active_lock: "InteractiveRuntimeLock | None" = None


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    start_ticks: int
    ppid: int
    uid: int
    user: str
    command: str
    tty: str
    session: str
    age_seconds: float


@dataclass(frozen=True)
class RuntimeLockOwner:
    identity: ProcessIdentity
    operation: str = ""
    operation_started_at: str = ""
    operation_heartbeat_at: str = ""
    metadata_valid: bool = False

    @property
    def operation_age_seconds(self) -> float | None:
        return _timestamp_age(self.operation_started_at)

    @property
    def heartbeat_age_seconds(self) -> float | None:
        return _timestamp_age(self.operation_heartbeat_at)

    @property
    def operation_recent(self) -> bool:
        age = self.heartbeat_age_seconds
        return bool(self.operation) and age is not None and age < RECENT_OPERATION_SECONDS


class RuntimeLockError(RuntimeError):
    pass


def _timestamp_age(value: str) -> float | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds())


def _proc_stat(pid: int) -> tuple[int, int]:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    right = raw.rfind(")")
    if right < 0:
        raise RuntimeLockError(f"Cannot parse /proc/{pid}/stat")
    fields = raw[right + 2 :].split()
    if len(fields) < 20:
        raise RuntimeLockError(f"Incomplete /proc/{pid}/stat")
    return int(fields[19]), int(fields[1])


def _proc_uid(pid: int) -> int:
    for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[1])
    raise RuntimeLockError(f"Cannot read UID for PID {pid}")


def _proc_command(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        values = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
        if values:
            return " ".join(values)
    except OSError:
        pass
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _proc_tty(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/fd/0")
    except OSError:
        return ""


def _proc_age_seconds(start_ticks: int) -> float:
    try:
        uptime = float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
        hz = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
        return max(0.0, uptime - (start_ticks / hz))
    except (OSError, ValueError, KeyError):
        return 0.0


def _session_kind(pid: int) -> str:
    current = pid
    seen: set[int] = set()
    for _ in range(16):
        if current <= 1 or current in seen:
            break
        seen.add(current)
        command = _proc_command(current).lower()
        if "tmux" in command:
            return "tmux"
        if "screen" in command:
            return "screen"
        if "sshd" in command:
            return "ssh"
        try:
            _, current = _proc_stat(current)
        except (OSError, RuntimeLockError, ValueError):
            break
    return "local"


def inspect_process(pid: int) -> ProcessIdentity | None:
    try:
        start_ticks, ppid = _proc_stat(pid)
        uid = _proc_uid(pid)
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
        return ProcessIdentity(
            pid=pid,
            start_ticks=start_ticks,
            ppid=ppid,
            uid=uid,
            user=user,
            command=_proc_command(pid),
            tty=_proc_tty(pid),
            session=_session_kind(pid),
            age_seconds=_proc_age_seconds(start_ticks),
        )
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError, RuntimeLockError, ValueError):
        return None


def _safe_open_lock(path: Path) -> int:
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise RuntimeLockError(f"Interactive lock is not a regular file: {path}")
    if st.st_uid != os.geteuid():
        os.close(fd)
        raise RuntimeLockError(f"Interactive lock has unexpected owner UID {st.st_uid}: {path}")
    os.fchmod(fd, 0o600)
    return fd


def _flock_owner_pid(st: os.stat_result) -> int | None:
    target = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    try:
        lines = Path("/proc/locks").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or parts[1] != "FLOCK":
            continue
        lock_ref = parts[5]
        try:
            major_hex, minor_hex, inode_text = lock_ref.split(":", 2)
            same = (
                int(major_hex, 16) == os.major(st.st_dev)
                and int(minor_hex, 16) == os.minor(st.st_dev)
                and int(inode_text) == st.st_ino
            )
        except (ValueError, TypeError):
            same = lock_ref == target
        if same:
            try:
                return int(parts[4])
            except ValueError:
                return None
    return None


def _read_metadata_fd(fd: int) -> dict:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 8192)
        if not raw:
            return {}
        value = json.loads(raw.decode("utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}


def _metadata_matches(meta: dict, identity: ProcessIdentity) -> bool:
    try:
        return (
            int(meta.get("version", 0)) == METADATA_VERSION
            and int(meta.get("pid", -1)) == identity.pid
            and int(meta.get("start_ticks", -1)) == identity.start_ticks
        )
    except (TypeError, ValueError):
        return False


def inspect_lock_owner(path: Path = LOCK_PATH) -> RuntimeLockOwner | None:
    try:
        fd = _safe_open_lock(path)
    except (FileNotFoundError, RuntimeLockError, OSError):
        return None
    try:
        st = os.fstat(fd)
        pid = _flock_owner_pid(st)
        if pid is None:
            return None
        identity = inspect_process(pid)
        if identity is None:
            return None
        meta = _read_metadata_fd(fd)
        valid = _metadata_matches(meta, identity)
        return RuntimeLockOwner(
            identity=identity,
            operation=str(meta.get("operation") or "") if valid else "",
            operation_started_at=str(meta.get("operation_started_at") or "") if valid else "",
            operation_heartbeat_at=str(meta.get("operation_heartbeat_at") or "") if valid else "",
            metadata_valid=valid,
        )
    finally:
        os.close(fd)


def _is_sys_apps_identity(identity: ProcessIdentity) -> bool:
    command = identity.command.lower()
    return ("venv_run.py" in command or "sys_apps" in command
            or command.endswith("/venv310/bin/python -m libs.app.cli --update"))


def owner_still_matches(owner: RuntimeLockOwner, path: Path = LOCK_PATH) -> bool:
    current = inspect_lock_owner(path)
    if current is None:
        return False
    return (
        current.identity.pid == owner.identity.pid
        and current.identity.start_ticks == owner.identity.start_ticks
        and _is_sys_apps_identity(current.identity)
    )


def _scheduled_owner(owner: RuntimeLockOwner) -> bool:
    return "--scheduler-tick" in owner.identity.command.split() or owner.operation == "sysapps.scheduled-update"


def terminate_lock_owner(
    owner: RuntimeLockOwner,
    *,
    force: bool = False,
    path: Path = LOCK_PATH,
) -> None:
    if _scheduled_owner(owner):
        raise RuntimeLockError("Scheduled Update cannot be terminated by menu recovery.")
    if not owner_still_matches(owner, path):
        raise RuntimeLockError("Lock owner identity changed or is not a verified SysApps process.")
    os.kill(owner.identity.pid, signal.SIGKILL if force else signal.SIGTERM)


def _format_age(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def _wait_for_reacquire(path: Path, seconds: float) -> InteractiveRuntimeLock | None:
    deadline = time.monotonic() + max(0.0, seconds)
    while time.monotonic() < deadline:
        lock, _ = try_acquire_interactive_lock(path)
        if lock is not None:
            return lock
        time.sleep(0.5)
    lock, _ = try_acquire_interactive_lock(path)
    return lock


def acquire_interactive_lock_with_recovery(
    path: Path = LOCK_PATH,
    *,
    allow_attach: bool = False,
) -> InteractiveRuntimeLock | None:
    """Acquire the interactive lock or offer guarded recovery of a verified owner."""
    from libs.JBLibs.c_menu import c_menu_block_items
    from libs.JBLibs.helper import loadLng
    from libs.JBLibs.input import confirm, select, select_item

    # Localization is needed only for the interactive conflict UI. Keeping it
    # lazy avoids logger/bootstrap side effects when runtime_lock is imported by
    # headless helpers, tests or the self-updater.
    loadLng()

    while True:
        lock, owner = try_acquire_interactive_lock(path)
        if lock is not None:
            return lock

        if owner is None:
            print(TXT_RUNTIME_LOCK_TITLE)
            print(TXT_RUNTIME_LOCK_UNKNOWN_OWNER)
            return None

        identity = owner.identity
        details = c_menu_block_items([
            (TXT_RUNTIME_LOCK_PID, str(identity.pid)),
            (TXT_RUNTIME_LOCK_USER, identity.user),
            (TXT_RUNTIME_LOCK_SESSION, identity.session),
            (TXT_RUNTIME_LOCK_TTY, identity.tty or "-"),
            (TXT_RUNTIME_LOCK_AGE, _format_age(identity.age_seconds)),
        ])
        if owner.operation:
            details.append((TXT_RUNTIME_LOCK_OPERATION, owner.operation))
            details.append((
                TXT_RUNTIME_LOCK_OPERATION_AGE,
                _format_age(owner.operation_age_seconds),
            ))
            details.append((
                TXT_RUNTIME_LOCK_HEARTBEAT,
                _format_age(owner.heartbeat_age_seconds),
            ))

        if not owner_still_matches(owner, path):
            print(TXT_RUNTIME_LOCK_TITLE)
            print(TXT_RUNTIME_LOCK_UNVERIFIED)
            return None

        recent = owner.operation_recent
        legacy_recent = (
            not owner.metadata_valid
            and identity.age_seconds < RECENT_OPERATION_SECONDS
        )
        choices = [
            select_item(TXT_RUNTIME_LOCK_WAIT, "w", "wait"),
        ]
        screen = None
        if allow_attach and not _scheduled_owner(owner):
            from libs.app import menu_screen

            screen = menu_screen.target(owner, path)
            if screen is not None:
                label = TXT_SCREEN_SHARE if screen.attached else TXT_SCREEN_RESUME
                choices.insert(0, select_item(label, "a", "attach"))
                details.append(TXT_SCREEN_HINT)

        message = None
        if _scheduled_owner(owner):
            message = TXT_RUNTIME_LOCK_SCHEDULED
        elif recent:
            message = TXT_RUNTIME_LOCK_RECENT
        elif legacy_recent:
            message = TXT_RUNTIME_LOCK_RECENT_LEGACY
        else:
            choices.extend([
                select_item(TXT_RUNTIME_LOCK_SOFT, "s", "soft"),
                select_item(TXT_RUNTIME_LOCK_FORCE, "k", "force"),
            ])

        selected = select(
            message,
            choices,
            title=TXT_RUNTIME_LOCK_TITLE,
            subTitle=details,
            processingText="",
        ).item
        if selected is None:
            return None

        action = str(selected.data)
        if action == "attach" and screen is not None:
            menu_screen.attach(owner, path, screen)
            # A successful exec replaces this process. A stale selection must
            # never start a replacement session or signal the original owner.
            print(TXT_SCREEN_CHANGED)
            return None

        if action == "wait":
            recovered = _wait_for_reacquire(path, 15.0)
            if recovered is not None:
                print(TXT_RUNTIME_LOCK_RECOVERED)
                return recovered
            continue

        if action == "soft":
            try:
                terminate_lock_owner(owner, path=path)
            except RuntimeLockError:
                print(TXT_RUNTIME_LOCK_CHANGED)
                continue
            print(TXT_RUNTIME_LOCK_SOFT_SENT.format(
                pid=identity.pid,
                seconds=int(SOFT_STOP_WAIT_SECONDS),
            ))
            recovered = _wait_for_reacquire(path, SOFT_STOP_WAIT_SECONDS)
            if recovered is not None:
                print(TXT_RUNTIME_LOCK_RECOVERED)
                return recovered
            print(TXT_RUNTIME_LOCK_SOFT_FAILED)
            continue

        if action == "force":
            if not confirm(TXT_RUNTIME_LOCK_FORCE_CONFIRM.format(pid=identity.pid)):
                continue
            try:
                terminate_lock_owner(owner, force=True, path=path)
            except RuntimeLockError:
                print(TXT_RUNTIME_LOCK_CHANGED)
                continue
            print(TXT_RUNTIME_LOCK_FORCE_SENT.format(pid=identity.pid))
            recovered = _wait_for_reacquire(path, 5.0)
            if recovered is not None:
                print(TXT_RUNTIME_LOCK_RECOVERED)
                return recovered


class InteractiveRuntimeLock:
    def __init__(self, fd: int, path: Path, identity: ProcessIdentity):
        self.fd = fd
        self.path = path
        self.identity = identity
        self.started_at = datetime.now(timezone.utc).isoformat()
        self._guard = threading.RLock()
        self._operation_stack: list[tuple[str, str]] = []
        self._write_metadata()

    @property
    def operation(self) -> str:
        with self._guard:
            return self._operation_stack[-1][0] if self._operation_stack else ""

    def _metadata(self) -> dict:
        operation = self._operation_stack[-1] if self._operation_stack else ("", "")
        heartbeat = datetime.now(timezone.utc).isoformat() if operation[0] else ""
        return {
            "version": METADATA_VERSION,
            "pid": self.identity.pid,
            "start_ticks": self.identity.start_ticks,
            "started_at": self.started_at,
            "user": self.identity.user,
            "tty": self.identity.tty,
            "session": self.identity.session,
            "operation": operation[0],
            "operation_started_at": operation[1],
            "operation_heartbeat_at": heartbeat,
        }

    def _write_metadata(self) -> None:
        with self._guard:
            payload = (json.dumps(self._metadata(), sort_keys=True) + "\n").encode("utf-8")
            os.lseek(self.fd, 0, os.SEEK_SET)
            os.ftruncate(self.fd, 0)
            os.write(self.fd, payload)
            os.fsync(self.fd)

    def touch_operation(self) -> None:
        with self._guard:
            if self._operation_stack:
                self._write_metadata()

    @contextmanager
    def operation_scope(self, name: str) -> Iterator[None]:
        label = str(name or "").strip()
        if not label:
            raise RuntimeLockError("Operation name must not be empty.")
        with self._guard:
            self._operation_stack.append((label, datetime.now(timezone.utc).isoformat()))
            self._write_metadata()
        try:
            yield
        finally:
            with self._guard:
                if self._operation_stack:
                    self._operation_stack.pop()
                self._write_metadata()

    def close(self) -> None:
        global _active_lock
        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
            if _active_lock is self:
                _active_lock = None


def try_acquire_interactive_lock(path: Path = LOCK_PATH) -> tuple[InteractiveRuntimeLock | None, RuntimeLockOwner | None]:
    global _active_lock
    fd = _safe_open_lock(path)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None, inspect_lock_owner(path)

    identity = inspect_process(os.getpid())
    if identity is None:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        raise RuntimeLockError("Cannot inspect current SysApps process.")
    lock = InteractiveRuntimeLock(fd, path, identity)
    _active_lock = lock
    return lock, None


def runtime_operation_active() -> bool:
    """Return whether this process holds the menu lock with a tracked operation."""
    return _active_lock is not None and bool(_active_lock.operation)


def touch_runtime_operation() -> None:
    lock = _active_lock
    if lock is not None:
        lock.touch_operation()


@contextmanager
def runtime_operation(name: str) -> Iterator[None]:
    lock = _active_lock
    if lock is None:
        yield
        return
    with lock.operation_scope(name):
        yield


def tracked_operation(name: str):
    def decorator(fn: _F) -> _F:
        @wraps(fn)
        def wrapped(*args, **kwargs):
            with runtime_operation(name):
                return fn(*args, **kwargs)
        return wrapped  # type: ignore[return-value]
    return decorator
