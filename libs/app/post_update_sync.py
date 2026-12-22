"""Durable, SHA-bound request for a post-update Hub inventory sync."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import time
import uuid

from libs.app.hub.sync_lock import HubSyncBusy, hub_sync_lock
from libs.app.scheduler_state import SchedulerStateError, _read, _write

PATH = Path('/etc/jb_sys_apps/post_update_hub_sync.json')
LOCK = Path('/run/lock/jb_sysapps_post_update_hub.lock')
RETRY_SECONDS = 600
_SHA = re.compile(r'[0-9a-f]{40}')
_TOKEN = re.compile(r'[0-9a-f]{32}')


@dataclass(frozen=True)
class Request:
    sha: str
    token: str
    attempt: int


def _load(path: Path, owner_uid: int) -> Request | None:
    value = _read(path, owner_uid)
    if value is None or value == {'format': 1, 'phase': 'idle'}:
        return None
    if (set(value) != {'format', 'phase', 'sha', 'token', 'attempt'}
            or value['phase'] != 'pending'
            or not isinstance(value['sha'], str) or not _SHA.fullmatch(value['sha'])
            or not isinstance(value['token'], str) or not _TOKEN.fullmatch(value['token'])
            or type(value['attempt']) is not int or not 0 <= value['attempt'] <= 2**40):
        raise SchedulerStateError('Invalid post-update Hub request.')
    return Request(value['sha'], value['token'], value['attempt'])


def _save(path: Path, uid: int, request: Request | None) -> None:
    value = {'format': 1, 'phase': 'idle'} if request is None else {
        'format': 1, 'phase': 'pending', 'sha': request.sha,
        'token': request.token, 'attempt': request.attempt,
    }
    _write(path, value, uid)


def mark(sha: str, *, path: Path = PATH, lock: Path = LOCK, owner_uid: int = 0) -> None:
    if not isinstance(sha, str) or not _SHA.fullmatch(sha):
        raise SchedulerStateError('Invalid post-update release identity.')
    try:
        with hub_sync_lock(path=lock):
            _load(path, owner_uid)
            _save(path, owner_uid, Request(sha, uuid.uuid4().hex, 0))
    except HubSyncBusy as exc:
        raise SchedulerStateError('Post-update Hub request is busy.') from exc


def current(*, path: Path = PATH, owner_uid: int = 0) -> Request | None:
    """Read the exact post-install receipt without consuming it."""
    return _load(path, owner_uid)


def begin(*, path: Path = PATH, lock: Path = LOCK, owner_uid: int = 0,
          now: int | None = None, retry_pending: bool = False) -> Request | None:
    now = int(time.time()) if now is None else now
    try:
        with hub_sync_lock(path=lock):
            current = _load(path, owner_uid)
            if current is None:
                return None
            if not retry_pending and current.attempt and current.attempt <= now < current.attempt + RETRY_SECONDS:
                return None
            updated = Request(current.sha, current.token, now)
            _save(path, owner_uid, updated)
            return updated
    except HubSyncBusy as exc:
        raise SchedulerStateError('Post-update Hub request is busy.') from exc


def complete(expected: Request, *, path: Path = PATH, lock: Path = LOCK, owner_uid: int = 0) -> bool:
    try:
        with hub_sync_lock(path=lock):
            if _load(path, owner_uid) != expected:
                return False
            _save(path, owner_uid, None)
            return True
    except HubSyncBusy as exc:
        raise SchedulerStateError('Post-update Hub request is busy.') from exc
