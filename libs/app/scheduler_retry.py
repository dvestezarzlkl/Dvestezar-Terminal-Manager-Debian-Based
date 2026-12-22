"""Persist the exact release selected before an unattended update hit a lock."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from libs.app.scheduler_state import (
    STATE_PATH, SchedulerStateError, _read, _write, _SHA, _VERSION, _timestamp,
)
from libs.app.self_updater import (
    RELEASE_TAG_PREFIX, UPDATE_CHANNELS, UPDATE_CHANNEL_PRERELEASE,
    ReleaseTarget, normalize_update_channel,
)

BUSY_RELEASE_PATH = STATE_PATH.with_name("scheduled_update_retry.json")


@dataclass(frozen=True)
class BusyRelease:
    before_sha: str
    target_sha: str
    version: str
    channel: str
    checked_at: int

    @property
    def target(self) -> ReleaseTarget:
        return ReleaseTarget(self.version, self.target_sha, RELEASE_TAG_PREFIX + self.version)


def load_busy_release(*, path: Path = BUSY_RELEASE_PATH, owner_uid: int = 0) -> BusyRelease | None:
    raw = _read(path, owner_uid)
    if raw is None or raw == {"format": 1, "phase": "idle"}:
        return None
    if (
        set(raw) != {"format", "phase", "before_sha", "target_sha", "version", "channel", "checked_at"}
        or raw["phase"] != "busy"
        or not all(isinstance(raw[key], str) and _SHA.fullmatch(raw[key]) for key in ("before_sha", "target_sha"))
        or not isinstance(raw["version"], str) or not _VERSION.fullmatch(raw["version"])
        or raw["channel"] not in (*UPDATE_CHANNELS, UPDATE_CHANNEL_PRERELEASE)
        or not _timestamp(raw["checked_at"])
    ):
        raise SchedulerStateError("Invalid deferred release identity.")
    return BusyRelease(
        raw["before_sha"], raw["target_sha"], raw["version"],
        normalize_update_channel(raw["channel"]), raw["checked_at"],
    )


def save_busy_release(
    selected: BusyRelease | None, *, path: Path = BUSY_RELEASE_PATH, owner_uid: int = 0,
) -> None:
    data = {"format": 1, "phase": "idle"} if selected is None else {
        "format": 1, "phase": "busy", **asdict(selected),
    }
    _write(path, data, owner_uid)
