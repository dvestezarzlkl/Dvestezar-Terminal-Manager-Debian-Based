"""Durable scheduler results for Hub delivery. Callers hold the Hub lock."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import stat
import time
from uuid import uuid4

from libs.app.scheduler_state import STATE_PATH, SchedulerStateError, _read, _write, _SHA, _VERSION


OUTBOX = STATE_PATH.with_name("scheduled_update_outbox")
_TOKEN = re.compile(r"[0-9a-f]{32}")
_RESULTS = frozenset({"installed", "failed", "blocked", "blocked-base", "blocked-hub", "blocked-policy", "repair-required"})
_REASONS = frozenset({
    "verified", "changed-base", "release-verification", "hub-compatibility", "invalid-sha",
    "unsupported-os", "invalid-runtime", "protected-runtime-change", "verification-failed",
    "dependency-stage-failed", "requirements-format", "requirements-manifest", "requirements-duplicates",
    "dependency-gitlink-change", "submodule-source", "submodule-stage", "submodule-activation",
    "candidate-verification", "source-activation", "runtime-activation", "setup",
    "dependency-check", "installed-verification", "pending-marker", "runtime-or-state",
    "unexpected-error", "unknown",
})
_ROLLBACKS = frozenset({"not-needed", "verified", "failed", "repair-required"})


@dataclass(frozen=True)
class UpdateOutcome:
    """The selected and observed Git identities and a finite diagnostic code."""

    token: str
    recorded_ns: int
    target_version: str
    target_sha: str
    installed_version: str
    installed_sha: str
    result: str
    reason: str
    rollback: str

    def valid(self) -> bool:
        return bool(
            isinstance(self.token, str) and _TOKEN.fullmatch(self.token)
            and type(self.recorded_ns) is int and 0 < self.recorded_ns < 2**63
            and isinstance(self.target_version, str) and len(self.target_version) <= 32
            and _VERSION.fullmatch(self.target_version)
            and isinstance(self.target_sha, str) and _SHA.fullmatch(self.target_sha)
            and isinstance(self.installed_version, str) and len(self.installed_version) <= 32
            and (not self.installed_version or _VERSION.fullmatch(self.installed_version))
            and isinstance(self.installed_sha, str)
            and (not self.installed_sha or _SHA.fullmatch(self.installed_sha))
            and isinstance(self.result, str) and self.result in _RESULTS
            and isinstance(self.reason, str) and self.reason in _REASONS
            and isinstance(self.rollback, str) and self.rollback in _ROLLBACKS
            and (self.result != "installed" or (
                self.target_version == self.installed_version and self.target_sha == self.installed_sha
                and self.reason == "verified" and self.rollback == "not-needed"
            ))
        )


def _safe_directory(path: Path, owner_uid: int) -> bool:
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != owner_uid or stat.S_IMODE(meta.st_mode) != 0o700:
        raise SchedulerStateError("Unsafe update outcome directory.")
    return True


def queue(outcome: UpdateOutcome, *, directory: Path = OUTBOX, owner_uid: int = 0) -> None:
    """Persist an immutable event before attempting network delivery."""
    if not outcome.valid():
        raise SchedulerStateError("Invalid update outcome.")
    parent = directory.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != owner_uid or parent.st_mode & 0o022:
        raise SchedulerStateError("Unsafe update outcome parent directory.")
    directory.mkdir(mode=0o700, exist_ok=True)
    _safe_directory(directory, owner_uid)
    path = directory / (outcome.token + ".json")
    if _read(path, owner_uid) is None:
        _write(path, {"format": 1, **asdict(outcome)}, owner_uid)


def has_pending(*, directory: Path = OUTBOX, owner_uid: int = 0) -> bool:
    return _safe_directory(directory, owner_uid) and any(directory.glob("*.json"))


def pending(*, directory: Path = OUTBOX, owner_uid: int = 0) -> tuple[UpdateOutcome, ...]:
    if not _safe_directory(directory, owner_uid):
        return ()
    result: list[UpdateOutcome] = []
    for path in directory.glob("*.json"):
        data = _read(path, owner_uid)
        if data is None:
            continue
        del data["format"]
        try:
            event = UpdateOutcome(**data)
        except TypeError as exc:
            raise SchedulerStateError("Invalid update outcome fields.") from exc
        if not event.valid() or event.token != path.stem:
            raise SchedulerStateError("Invalid queued update outcome.")
        result.append(event)
    return tuple(sorted(result, key=lambda event: (event.recorded_ns, event.token)))


def acknowledge(event: UpdateOutcome, *, directory: Path = OUTBOX, owner_uid: int = 0) -> None:
    """Remove only the event acknowledged by the committed Hub transaction."""
    if not _safe_directory(directory, owner_uid):
        return
    path = directory / (event.token + ".json")
    if _read(path, owner_uid) == {"format": 1, **asdict(event)}:
        path.unlink()


def queue_verified_request(installed_sha: str, installed_version: str) -> None:
    """Capture a finished update using the receipt understood by older clients."""
    from libs.app.post_update_sync import current

    request = current()
    if request is not None and request.sha == installed_sha:
        queue(UpdateOutcome(
            request.token, time.time_ns(), installed_version, installed_sha,
            installed_version, installed_sha, "installed", "verified", "not-needed",
        ))


def failure(
    target_version: str, target_sha: str, installed_version: str, installed_sha: str,
    result: str, reason: str, rollback: str,
) -> UpdateOutcome:
    return UpdateOutcome(
        uuid4().hex, time.time_ns(), target_version, target_sha, installed_version, installed_sha,
        result if result in _RESULTS else "failed",
        reason if reason in _REASONS else "unknown",
        rollback if rollback in _ROLLBACKS else "not-needed",
    )
