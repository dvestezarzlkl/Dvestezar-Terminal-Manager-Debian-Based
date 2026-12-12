"""Crash-safe local persistence and expiry reconciliation for break-glass grants.

This layer owns only local 0600 state transitions. Account/SSHD mutation is
provided later through injected apply/revoke callbacks. The important invariant
is persisted PENDING -> APPLYING before the first system mutation.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Callable, Optional

from libs.JBLibs.helper import getConfigPath
from libs.app import g_def as defs
from libs.app.break_glass import (
    BreakGlassGrant,
    BreakGlassError,
    ensure_apply_window,
    grant_from_document,
    grant_state,
    grant_to_document,
    validate_grant,
)


STORE_NAME = "break_glass_grants.json"
STORE_VERSION = 1
MAX_STORE_BYTES = 1024 * 1024
MAX_LOCAL_GRANTS = 256

STATUS_PENDING = "pending"
STATUS_APPLYING = "applying"
STATUS_ACTIVE = "active"
STATUS_REVOKED = "revoked"
STATUS_REJECTED_EXPIRED = "rejected_expired"
STATUSES = frozenset({
    STATUS_PENDING,
    STATUS_APPLYING,
    STATUS_ACTIVE,
    STATUS_REVOKED,
    STATUS_REJECTED_EXPIRED,
})


class BreakGlassStoreError(ValueError):
    pass


class BreakGlassStoreConflict(BreakGlassStoreError):
    pass


@dataclass(frozen=True)
class LocalBreakGlassRecord:
    grant: BreakGlassGrant
    status: str
    applied_at: datetime | None = None
    completed_at: datetime | None = None
    last_error: str = ""


@dataclass(frozen=True)
class BreakGlassStore:
    machine_id: str
    records: tuple[LocalBreakGlassRecord, ...] = ()


@dataclass(frozen=True)
class BreakGlassExpiryResult:
    revoked: int = 0
    rejected_expired: int = 0
    failed: int = 0
    next_expiry: datetime | None = None


def store_path(*, create_dir: bool = False) -> Path:
    return Path(getConfigPath(
        configName=STORE_NAME,
        appName=defs.APP_NAME,
        fromEtc=defs.CONFIG_ETC,
        createIfNotExist=create_dir,
    ))


def _utc(value: datetime, label: str) -> datetime:
    if not isinstance(value, datetime):
        raise BreakGlassStoreError(f"{label} must be a datetime.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise BreakGlassStoreError(f"{label} must be timezone-aware.")
    return value.astimezone(timezone.utc)


def _machine_id(value: str) -> str:
    machine = str(value or "").strip()
    if (
        not machine
        or len(machine) > 128
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in machine)
    ):
        raise BreakGlassStoreError("Invalid break-glass machine_id.")
    return machine


def _optional_time(value, label: str) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return _utc(value, label)
    if not isinstance(value, str):
        raise BreakGlassStoreError(f"{label} must be ISO datetime/null.")
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError as exc:
        raise BreakGlassStoreError(f"Invalid {label}.") from exc
    return _utc(parsed, label)


def _error_name(value: str) -> str:
    error = str(value or "").strip()
    if len(error) > 128 or any(
        not (ch.isalnum() or ch in "._-") for ch in error
    ):
        raise BreakGlassStoreError("Invalid break-glass last_error.")
    return error


def _validate_record(record: LocalBreakGlassRecord) -> LocalBreakGlassRecord:
    if not isinstance(record, LocalBreakGlassRecord):
        raise BreakGlassStoreError("Invalid break-glass local record.")
    grant = validate_grant(record.grant)
    status_value = str(record.status or "").strip()
    if status_value not in STATUSES:
        raise BreakGlassStoreError("Invalid break-glass local status.")
    applied = _optional_time(record.applied_at, "applied_at")
    completed = _optional_time(record.completed_at, "completed_at")
    error = _error_name(record.last_error)

    if status_value == STATUS_PENDING and (applied or completed):
        raise BreakGlassStoreError("Pending break-glass record cannot be completed.")
    if status_value in {STATUS_APPLYING, STATUS_ACTIVE} and completed:
        raise BreakGlassStoreError("Live break-glass record cannot be completed.")
    if status_value == STATUS_ACTIVE and applied is None:
        raise BreakGlassStoreError("Active break-glass record requires applied_at.")
    if status_value in {STATUS_REVOKED, STATUS_REJECTED_EXPIRED} and completed is None:
        raise BreakGlassStoreError("Completed break-glass record requires completed_at.")
    if status_value == STATUS_REJECTED_EXPIRED and applied is not None:
        raise BreakGlassStoreError("Rejected expired grant was never applied.")
    return LocalBreakGlassRecord(
        grant=grant,
        status=status_value,
        applied_at=applied,
        completed_at=completed,
        last_error=error,
    )


def _record_to_raw(record: LocalBreakGlassRecord) -> dict:
    item = _validate_record(record)
    return {
        "grant": dict(grant_to_document(item.grant)),
        "status": item.status,
        "applied_at": item.applied_at.isoformat() if item.applied_at else None,
        "completed_at": item.completed_at.isoformat() if item.completed_at else None,
        "last_error": item.last_error,
    }


def _record_from_raw(raw) -> LocalBreakGlassRecord:
    if not isinstance(raw, dict):
        raise BreakGlassStoreError("Break-glass local record must be an object.")
    allowed = {"grant", "status", "applied_at", "completed_at", "last_error"}
    if set(raw) - allowed or allowed - set(raw):
        raise BreakGlassStoreError("Invalid break-glass local record fields.")
    try:
        grant = grant_from_document(raw["grant"])
    except BreakGlassError as exc:
        raise BreakGlassStoreError(str(exc)) from exc
    return _validate_record(LocalBreakGlassRecord(
        grant=grant,
        status=str(raw["status"]),
        applied_at=_optional_time(raw["applied_at"], "applied_at"),
        completed_at=_optional_time(raw["completed_at"], "completed_at"),
        last_error=str(raw["last_error"] or ""),
    ))


def _validate_store(store: BreakGlassStore) -> BreakGlassStore:
    if not isinstance(store, BreakGlassStore):
        raise BreakGlassStoreError("Invalid break-glass store.")
    machine = _machine_id(store.machine_id)
    if len(store.records) > MAX_LOCAL_GRANTS:
        raise BreakGlassStoreError("Too many local break-glass grants.")
    records = tuple(_validate_record(item) for item in store.records)
    ids = [item.grant.grant_id for item in records]
    users = [item.grant.username for item in records]
    if len(ids) != len(set(ids)):
        raise BreakGlassStoreError("Duplicate local break-glass grant_id.")
    if len(users) != len(set(users)):
        raise BreakGlassStoreError("Duplicate local break-glass username.")
    return BreakGlassStore(machine, records)


def load_store(
    path: Path | None = None,
    *,
    expected_machine_id: str | None = None,
) -> BreakGlassStore:
    expected = _machine_id(expected_machine_id) if expected_machine_id else ""
    target = path or store_path(create_dir=False)
    if not target.exists():
        return BreakGlassStore(expected, ())
    if target.is_symlink() or not target.is_file():
        raise BreakGlassStoreError(f"Unsafe break-glass store path: {target}")
    info = target.stat()
    if info.st_size > MAX_STORE_BYTES:
        raise BreakGlassStoreError("Break-glass store exceeds size limit.")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise BreakGlassStoreError(
            "Break-glass store must not be group/world accessible."
        )
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BreakGlassStoreError("Cannot read break-glass store.") from exc
    if not isinstance(raw, dict) or raw.get("version") != STORE_VERSION:
        raise BreakGlassStoreError("Unsupported break-glass store.")
    machine = _machine_id(raw.get("machine_id"))
    if expected and machine != expected:
        raise BreakGlassStoreError("Break-glass store belongs to another machine.")
    rows = raw.get("records")
    if not isinstance(rows, list):
        raise BreakGlassStoreError("Break-glass store records must be an array.")
    return _validate_store(BreakGlassStore(
        machine_id=machine,
        records=tuple(_record_from_raw(item) for item in rows),
    ))


def save_store(
    store: BreakGlassStore,
    path: Path | None = None,
) -> Path:
    current = _validate_store(store)
    target = path or store_path(create_dir=True)
    if target.exists() and (target.is_symlink() or not target.is_file()):
        raise BreakGlassStoreError(f"Unsafe break-glass store path: {target}")
    target.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if target.parent.is_symlink() or not target.parent.is_dir():
        raise BreakGlassStoreError(
            f"Unsafe break-glass store directory: {target.parent}"
        )
    payload = json.dumps({
        "version": STORE_VERSION,
        "machine_id": current.machine_id,
        "records": [_record_to_raw(item) for item in current.records],
    }, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    encoded = payload.encode("utf-8")
    if len(encoded) > MAX_STORE_BYTES:
        raise BreakGlassStoreError("Break-glass store exceeds size limit.")

    descriptor, tmp_name = tempfile.mkstemp(
        prefix=target.name + ".",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    finally:
        if tmp.exists():
            tmp.unlink()
    return target


def _replace_record(
    store: BreakGlassStore,
    record: LocalBreakGlassRecord,
) -> BreakGlassStore:
    updated = []
    found = False
    for item in store.records:
        if item.grant.grant_id == record.grant.grant_id:
            updated.append(_validate_record(record))
            found = True
        else:
            updated.append(item)
    if not found:
        raise BreakGlassStoreError("Break-glass grant is not staged locally.")
    return BreakGlassStore(store.machine_id, tuple(updated))


def _find(store: BreakGlassStore, grant_id: str) -> LocalBreakGlassRecord:
    matches = [
        item for item in store.records
        if item.grant.grant_id == str(grant_id or "").strip()
    ]
    if len(matches) != 1:
        raise BreakGlassStoreError("Break-glass grant is not staged locally.")
    return matches[0]


def stage_grant(
    *,
    machine_id: str,
    grant: BreakGlassGrant,
    now: datetime,
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    machine = _machine_id(machine_id)
    current = load_store(path, expected_machine_id=machine)
    item = validate_grant(grant)
    timestamp = _utc(now, "now")

    existing = next(
        (row for row in current.records if row.grant.grant_id == item.grant_id),
        None,
    )
    if existing is not None:
        if grant_to_document(existing.grant) != grant_to_document(item):
            raise BreakGlassStoreConflict(
                "Break-glass grant_id already exists with different content."
            )
        return existing
    if any(row.grant.username == item.username for row in current.records):
        raise BreakGlassStoreConflict(
            "Break-glass username is already owned by another grant."
        )
    if len(current.records) >= MAX_LOCAL_GRANTS:
        raise BreakGlassStoreError("Too many local break-glass grants.")

    expired = grant_state(item, now=timestamp) == "expired"
    record = LocalBreakGlassRecord(
        grant=item,
        status=STATUS_REJECTED_EXPIRED if expired else STATUS_PENDING,
        completed_at=timestamp if expired else None,
    )
    next_store = BreakGlassStore(
        machine,
        (*current.records, record),
    )
    save_store(next_store, path)
    return record


def begin_apply(
    *,
    machine_id: str,
    grant_id: str,
    now: datetime,
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    current = load_store(path, expected_machine_id=machine_id)
    record = _find(current, grant_id)
    timestamp = _utc(now, "now")
    ensure_apply_window(record.grant, now=timestamp)

    if record.status in {STATUS_APPLYING, STATUS_ACTIVE}:
        return record
    if record.status != STATUS_PENDING:
        raise BreakGlassStoreError(
            f"Break-glass grant cannot enter apply from {record.status}."
        )

    applying = replace(
        record,
        status=STATUS_APPLYING,
        last_error="",
    )
    save_store(_replace_record(current, applying), path)
    return applying


def mark_active(
    *,
    machine_id: str,
    grant_id: str,
    applied_at: datetime,
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    current = load_store(path, expected_machine_id=machine_id)
    record = _find(current, grant_id)
    timestamp = _utc(applied_at, "applied_at")
    ensure_apply_window(record.grant, now=timestamp)
    if record.status == STATUS_ACTIVE:
        return record
    if record.status != STATUS_APPLYING:
        raise BreakGlassStoreError(
            f"Break-glass grant cannot become active from {record.status}."
        )
    active = replace(
        record,
        status=STATUS_ACTIVE,
        applied_at=timestamp,
        last_error="",
    )
    save_store(_replace_record(current, active), path)
    return active


def mark_apply_rolled_back(
    *,
    machine_id: str,
    grant_id: str,
    now: datetime,
    error_type: str = "",
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    current = load_store(path, expected_machine_id=machine_id)
    record = _find(current, grant_id)
    if record.status != STATUS_APPLYING:
        raise BreakGlassStoreError(
            "Only APPLYING break-glass grant can be rolled back."
        )
    timestamp = _utc(now, "now")
    expired = grant_state(record.grant, now=timestamp) == "expired"
    reverted = replace(
        record,
        status=STATUS_REJECTED_EXPIRED if expired else STATUS_PENDING,
        applied_at=None,
        completed_at=timestamp if expired else None,
        last_error=_error_name(error_type),
    )
    save_store(_replace_record(current, reverted), path)
    return reverted



def get_record(
    *,
    machine_id: str,
    grant_id: str,
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    current = load_store(path, expected_machine_id=machine_id)
    return _find(current, grant_id)


def mark_live_error(
    *,
    machine_id: str,
    grant_id: str,
    error_type: str,
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    current = load_store(path, expected_machine_id=machine_id)
    record = _find(current, grant_id)
    if record.status not in {STATUS_APPLYING, STATUS_ACTIVE}:
        raise BreakGlassStoreError(
            "Only APPLYING/ACTIVE break-glass grant can retain a live error."
        )
    failed = replace(
        record,
        last_error=_error_name(error_type),
    )
    save_store(_replace_record(current, failed), path)
    return failed


def mark_revoked(
    *,
    machine_id: str,
    grant_id: str,
    completed_at: datetime,
    path: Path | None = None,
) -> LocalBreakGlassRecord:
    current = load_store(path, expected_machine_id=machine_id)
    record = _find(current, grant_id)
    if record.status in {STATUS_REVOKED, STATUS_REJECTED_EXPIRED}:
        return record
    if record.status not in {
        STATUS_PENDING,
        STATUS_APPLYING,
        STATUS_ACTIVE,
    }:
        raise BreakGlassStoreError(
            f"Break-glass grant cannot be revoked from {record.status}."
        )
    done = replace(
        record,
        status=STATUS_REVOKED,
        completed_at=_utc(completed_at, "completed_at"),
        last_error="",
    )
    save_store(_replace_record(current, done), path)
    return done

def reconcile_expired(
    *,
    machine_id: str,
    now: datetime,
    revoke: Callable[[LocalBreakGlassRecord], None],
    path: Path | None = None,
) -> BreakGlassExpiryResult:
    if not callable(revoke):
        raise TypeError("revoke must be callable")
    timestamp = _utc(now, "now")
    current = load_store(path, expected_machine_id=machine_id)
    revoked = 0
    rejected = 0
    failed = 0

    # Persist every terminal transition independently. If the process crashes
    # after revoke but before save, the next run safely repeats idempotent revoke.
    for original in tuple(current.records):
        record = _find(current, original.grant.grant_id)
        if record.status in {STATUS_REVOKED, STATUS_REJECTED_EXPIRED}:
            continue
        if grant_state(record.grant, now=timestamp) != "expired":
            continue

        if record.status == STATUS_PENDING:
            done = replace(
                record,
                status=STATUS_REJECTED_EXPIRED,
                completed_at=timestamp,
                last_error="",
            )
            current = _replace_record(current, done)
            save_store(current, path)
            rejected += 1
            continue

        if record.status not in {STATUS_APPLYING, STATUS_ACTIVE}:
            continue
        try:
            revoke(record)
        except Exception as exc:
            failed_record = replace(
                record,
                last_error=type(exc).__name__,
            )
            current = _replace_record(current, failed_record)
            save_store(current, path)
            failed += 1
            continue

        done = replace(
            record,
            status=STATUS_REVOKED,
            completed_at=timestamp,
            last_error="",
        )
        current = _replace_record(current, done)
        save_store(current, path)
        revoked += 1

    next_expiry: Optional[datetime] = None
    for record in current.records:
        if record.status not in {
            STATUS_PENDING,
            STATUS_APPLYING,
            STATUS_ACTIVE,
        }:
            continue
        expiry = record.grant.expires_at
        if expiry > timestamp and (
            next_expiry is None or expiry < next_expiry
        ):
            next_expiry = expiry

    return BreakGlassExpiryResult(
        revoked=revoked,
        rejected_expired=rejected,
        failed=failed,
        next_expiry=next_expiry,
    )
