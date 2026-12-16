"""Root-owned durable scheduler history and interrupted-install marker.

The scheduler tick lock serializes history. The interactive runtime lock
serializes pending-install changes, including manual recovery. Store only
bounded status codes, timestamps and release identity, never command output.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import time

from libs.JBLibs.managed_fs import (
    ManagedFsError, ensure_managed_file, snapshot_managed_path,
)

STATE_PATH = Path("/etc/jb_sys_apps/scheduler_state.json")
PENDING_PATH = STATE_PATH.with_name("scheduled_update_pending.json")
MAX_BYTES = 16384
_SHA = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?")
UPDATE_CHECK_INTERVALS = (15, 30, 60, 120, 360, 720, 1440)
HUB_INTERVALS = (30, 60, 120, 360, 720, 1440)
RETRY_SECONDS = 600
_CODES = frozenset({
    "never", "checking", "current", "available", "unknown", "disabled",
    "local-ahead", "busy", "blocked", "installing", "installed", "warning",
    "repair-required", "failed", "running", "ok", "skipped",
    "blocked-hub", "blocked-policy", "blocked-base",
})


class SchedulerStateError(RuntimeError):
    """Invalid durable scheduler state; no unattended mutation is permitted."""


@dataclass
class Job:
    attempt: int = 0
    success: int = 0
    result: str = "never"

    def start(self, now: int, code: str = "running") -> None:
        self.attempt = now
        self.result = code

    def finish(self, now: int, code: str, *, ok: bool = False) -> None:
        self.result = code
        if ok:
            self.success = now


@dataclass
class History:
    check: Job = field(default_factory=Job)
    update: Job = field(default_factory=Job)
    hub: Job = field(default_factory=Job)
    available_version: str = ""


@dataclass(frozen=True)
class PendingInstall:
    before_sha: str
    target_sha: str
    version: str
    started: int


def _read(path: Path, owner_uid: int) -> dict | None:
    try:
        parent = snapshot_managed_path(path.parent)
        if parent.kind == "missing":
            return None
        if parent.kind != "directory" or parent.uid != owner_uid or parent.mode & 0o022:
            raise SchedulerStateError("Unsafe scheduler state directory.")
        snap = snapshot_managed_path(path, max_file_bytes=MAX_BYTES)
        if snap.kind == "missing":
            return None
        if snap.kind != "file" or snap.uid != owner_uid or snap.mode != 0o600:
            raise SchedulerStateError("Unsafe scheduler state file.")
        raw = json.loads(snap.data.decode("utf-8"))
        if not isinstance(raw, dict) or type(raw.get("format")) is not int or raw["format"] != 1:
            raise SchedulerStateError("Invalid scheduler state format.")
        return raw
    except (OSError, ValueError, UnicodeError, ManagedFsError) as exc:
        raise SchedulerStateError("Cannot read scheduler state.") from exc


def _write(path: Path, data: dict, owner_uid: int) -> None:
    # Validate the existing file/directory instead of overwriting foreign or
    # corrupt state. managed_fs publishes the new regular file atomically.
    _read(path, owner_uid)
    encoded = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(encoded) > MAX_BYTES:
        raise SchedulerStateError("Scheduler state exceeds limit.")
    try:
        ensure_managed_file(path, encoded, mode=0o600, uid=owner_uid, max_file_bytes=MAX_BYTES)
    except (OSError, ManagedFsError) as exc:
        raise SchedulerStateError("Cannot persist scheduler state.") from exc
    if _read(path, owner_uid) != data:
        raise SchedulerStateError("Scheduler state read-back failed.")


def _timestamp(value) -> bool:
    return type(value) is int and 0 <= value <= 2**40


def _job(raw) -> Job:
    if (
        not isinstance(raw, dict) or set(raw) != {"attempt", "success", "result"}
        or not _timestamp(raw["attempt"]) or not _timestamp(raw["success"])
        or not isinstance(raw["result"], str) or raw["result"] not in _CODES
    ):
        raise SchedulerStateError("Invalid scheduler job history.")
    return Job(**raw)


def load_history(*, path: Path = STATE_PATH, owner_uid: int = 0) -> History:
    raw = _read(path, owner_uid)
    if raw is None:
        return History()
    if set(raw) != {"format", "check", "update", "hub", "available_version"}:
        raise SchedulerStateError("Invalid scheduler history fields.")
    version = raw["available_version"]
    if not isinstance(version, str) or (version and not _VERSION.fullmatch(version)):
        raise SchedulerStateError("Invalid scheduled release version.")
    return History(_job(raw["check"]), _job(raw["update"]), _job(raw["hub"]), version)


def save_history(history: History, *, path: Path = STATE_PATH, owner_uid: int = 0) -> None:
    data = {"format": 1, **asdict(history)}
    for key in ("check", "update", "hub"):
        _job(data[key])
    _write(path, data, owner_uid)


def load_pending(*, path: Path = PENDING_PATH, owner_uid: int = 0) -> PendingInstall | None:
    raw = _read(path, owner_uid)
    if raw is None or raw == {"format": 1, "phase": "idle"}:
        return None
    if set(raw) != {"format", "phase", "before_sha", "target_sha", "version", "started"}:
        raise SchedulerStateError("Invalid pending installation fields.")
    if (
        raw["phase"] != "applying"
        or not all(isinstance(raw[k], str) and _SHA.fullmatch(raw[k])
                   for k in ("before_sha", "target_sha"))
        or not isinstance(raw["version"], str) or not _VERSION.fullmatch(raw["version"])
        or not _timestamp(raw["started"])
    ):
        raise SchedulerStateError("Invalid pending installation identity.")
    return PendingInstall(raw["before_sha"], raw["target_sha"], raw["version"], raw["started"])


def begin_install(before_sha: str, target_sha: str, version: str, *,
                  path: Path = PENDING_PATH, owner_uid: int = 0) -> PendingInstall:
    if load_pending(path=path, owner_uid=owner_uid) is not None:
        raise SchedulerStateError("Previous scheduled install requires repair.")
    if not _SHA.fullmatch(before_sha) or not _SHA.fullmatch(target_sha) or not _VERSION.fullmatch(version):
        raise SchedulerStateError("Invalid release identity.")
    pending = PendingInstall(before_sha, target_sha, version, int(time.time()))
    _write(path, {"format": 1, "phase": "applying", **asdict(pending)}, owner_uid)
    return pending


def finish_install(expected: PendingInstall, *, path: Path = PENDING_PATH, owner_uid: int = 0) -> None:
    if load_pending(path=path, owner_uid=owner_uid) != expected:
        raise SchedulerStateError("Pending install changed; review required.")
    _write(path, {"format": 1, "phase": "idle"}, owner_uid)


def next_due_at(
    job: Job,
    now: int,
    interval_seconds: int,
    *,
    retry_seconds: int = RETRY_SECONDS,
) -> int:
    """Return the next epoch at which a job may run.

    A recent attempt delays a retry, while a successful run owns the normal
    cadence.  Taking the later of both timestamps preserves the existing
    bounded-retry behavior.  A backwards clock jump makes the job due now,
    matching the fail-open behavior of :func:`due`.
    """
    if type(interval_seconds) is not int or interval_seconds <= 0:
        raise ValueError("Scheduler interval must be a positive integer.")
    if type(retry_seconds) is not int or retry_seconds <= 0:
        raise ValueError("Scheduler retry interval must be a positive integer.")

    if job.attempt and now < job.attempt:
        return now
    if job.success and now < job.success:
        return now

    retry_at = job.attempt + retry_seconds if job.attempt else now
    cadence_at = job.success + interval_seconds if job.success else now
    return max(now, retry_at, cadence_at)


def due(job: Job, now: int, interval_seconds: int, *, retry_seconds: int = RETRY_SECONDS) -> bool:
    """Separate successful cadence from bounded retries; tolerate clock correction."""
    return next_due_at(
        job, now, interval_seconds, retry_seconds=retry_seconds
    ) <= now
