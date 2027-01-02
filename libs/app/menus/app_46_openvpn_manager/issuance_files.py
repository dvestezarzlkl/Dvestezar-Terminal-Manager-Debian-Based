"""Lock, verify and recover the local files of a Webmin client issuance."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Callable, ContextManager, Iterator

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)

from .webmin_ca import WebminCA


class PendingIssuanceError(RuntimeError):
    """The CA is busy or a previous write requires recovery."""


@dataclass(frozen=True)
class SnapshotChange:
    before: ManagedPathSnapshot = field(repr=False)
    kind: str
    mode: int
    digest: str


@dataclass(frozen=True)
class Change:
    before: ManagedPathSnapshot = field(repr=False)
    mode: int
    data: bytes | None = field(repr=False)

    def recovery(self) -> SnapshotChange:
        if self.data is None:
            return SnapshotChange(self.before, "directory", self.mode, "")
        digest = hashlib.sha256(self.data).hexdigest()
        return SnapshotChange(self.before, "file", self.mode, digest)


@dataclass(frozen=True)
class PendingIssuance:
    unit: str
    common_name: str
    serial_filename: str
    changes: tuple[SnapshotChange, ...]
    renewal: bool = False


def pending_path(ca: WebminCA) -> Path:
    return ca.index.parent / ".sysapps-openvpn-pending.json"


def trusted_directory(path: Path) -> None:
    meta = snapshot_managed_path(path)
    if meta.kind != "directory" or meta.uid != os.geteuid() or meta.mode is None or meta.mode & 0o022:
        raise PendingIssuanceError("OpenVPN directory has an unverified owner or permissions")


@contextmanager
def openvpn_file_lock(directory: Path, *, initialization: bool = False) -> Iterator[None]:
    """Serialize local CA operations or creation of new OpenVPN instances."""
    import fcntl

    trusted_directory(directory)
    lock = directory / (".sysapps-openvpn-init.lock" if initialization else ".sysapps-openvpn-issue.lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PendingIssuanceError("CA lock is not protected")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise PendingIssuanceError("CA issuance is already in progress") from error
        yield
    finally:
        os.close(fd)


def issuance_lock(ca: WebminCA) -> ContextManager[None]:
    """Serialize issuance and recovery for the selected CA."""
    return openvpn_file_lock(ca.index.parent)


def _serialize(pending: PendingIssuance) -> bytes:
    def row(change: SnapshotChange) -> dict[str, object]:
        state = change.before
        return {
            "path": str(state.path), "before_kind": state.kind, "before_mode": state.mode,
            "before_uid": state.uid, "before_gid": state.gid,
            "before_data": base64.b64encode(state.data).decode("ascii"),
            "kind": change.kind, "mode": change.mode, "digest": change.digest,
        }

    return json.dumps({
        "version": 2 if pending.renewal else 1, "unit": pending.unit, "common_name": pending.common_name,
        "serial_filename": pending.serial_filename, "changes": [row(change) for change in pending.changes],
    }, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def load_pending(ca: WebminCA) -> PendingIssuance | None:
    """Load a root-only journal. The caller must validate destinations against the instance."""
    record = snapshot_managed_path(pending_path(ca))
    if record.kind == "missing":
        return None
    if record.kind != "file" or record.uid != os.geteuid() or record.mode != 0o600:
        raise PendingIssuanceError("CA recovery record is not protected")
    try:
        value = json.loads(record.data)
        rows = value["changes"]
        if (value["version"] not in (1, 2) or not re.fullmatch(r"openvpn(?:[-@][a-zA-Z0-9_.@-]*)?\.service", value["unit"])
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", value["common_name"])
                or not re.fullmatch(r"[a-fA-F0-9]{1,40}\.pem", value["serial_filename"])
                or not isinstance(rows, list) or not 1 <= len(rows) <= 24):
            raise ValueError("invalid recovery header")
        changes: list[SnapshotChange] = []
        seen: set[Path] = set()
        for row in rows:
            path = Path(row["path"])
            kind, mode = row["kind"], row["mode"]
            old_kind, old_mode = row["before_kind"], row["before_mode"]
            data = base64.b64decode(row["before_data"], validate=True)
            if (not path.is_absolute() or ".." in path.parts or path in seen
                    or kind not in {"directory", "file"} or old_kind not in {"missing", "file"}
                    or type(mode) is not int or not 0 <= mode <= 0o777 or mode & 0o022
                    or (kind == "directory" and mode != 0o700)
                    or not (old_mode is None or type(old_mode) is int and 0 <= old_mode <= 0o777)
                    or (old_kind == "file" and (old_mode is None or row["before_uid"] != os.geteuid()
                                               or type(row["before_gid"]) is not int or row["before_gid"] < 0))
                    or (old_kind == "missing" and (old_mode is not None or row["before_uid"] is not None
                                                    or row["before_gid"] is not None or data))
                    or (kind == "file" and not re.fullmatch(r"[a-f0-9]{64}", row["digest"]))
                    or (kind == "directory" and (row["digest"] or old_kind != "missing"))):
                raise ValueError("invalid recovery path or file metadata")
            snapshot = ManagedPathSnapshot(
                path=path, kind=old_kind, mode=old_mode, uid=row["before_uid"], gid=row["before_gid"],
                data=data, sha256=hashlib.sha256(data).hexdigest() if old_kind == "file" else "", size=len(data),
            )
            changes.append(SnapshotChange(snapshot, kind, mode, row["digest"]))
            seen.add(path)
        return PendingIssuance(value["unit"], value["common_name"], value["serial_filename"],
                               tuple(changes), value["version"] == 2)
    except (KeyError, TypeError, ValueError) as error:
        raise PendingIssuanceError("unverified CA recovery record") from error


def snapshot_output(path: Path) -> ManagedPathSnapshot:
    """Use the shared snapshot API, allowing a planned parent to be absent."""
    try:
        return snapshot_managed_path(path)
    except ManagedFsError:
        for parent in path.parents:
            if parent == Path("/"):
                break
            try:
                state = snapshot_managed_path(parent)
            except ManagedFsError:
                continue
            if state.kind == "missing":
                return ManagedPathSnapshot(path=path, kind="missing")
            break
        raise


def _written(change: SnapshotChange, current: ManagedPathSnapshot) -> bool:
    return (
        current.kind == change.kind and current.mode == change.mode and current.uid == os.geteuid()
        and (change.kind == "directory" or current.sha256 == change.digest)
    )


def _fsync_parent(path: Path) -> None:
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(change: Change) -> None:
    path = change.before.path
    if snapshot_output(path) != change.before:
        raise PendingIssuanceError("a planned file changed before issuance")
    if change.data is None:
        path.mkdir(mode=change.mode)
        os.chmod(path, change.mode)
        _fsync_parent(path)
    elif change.before.kind == "missing":
        # Shared atomic writer stages the bytes. A hard link publishes a new
        # file without allowing a racing creator's existing file to be replaced.
        stage = path.parent / f".sysapps-new-{secrets.token_hex(12)}"
        try:
            ensure_managed_file(stage, change.data, mode=change.mode)
            os.link(stage, path, follow_symlinks=False)
        finally:
            stage.unlink(missing_ok=True)
            _fsync_parent(path)
    else:
        ensure_managed_file(path, change.data, mode=change.mode)


def _published(pending: PendingIssuance) -> bool:
    """Version 2 publishes its signed CRL last. Never undo that access decision."""
    if not pending.renewal:
        return False
    seal = pending.changes[-1]
    actual = snapshot_output(seal.before.path)
    if actual == seal.before:
        return False
    if not _written(seal, actual):
        raise PendingIssuanceError("CRL changed externally during renewal")
    return True


def _verify_outputs(pending: PendingIssuance) -> None:
    if any(not _written(change, snapshot_output(change.before.path)) for change in pending.changes):
        raise PendingIssuanceError("CA issuance output did not verify")


def _rollback(ca: WebminCA, pending: PendingIssuance) -> None:
    if _published(pending):
        raise PendingIssuanceError("renewal published, finish verification and disconnect")
    needing_restore = []
    for change in reversed(pending.changes):
        current = snapshot_output(change.before.path)
        if current == change.before:
            continue
        if not _written(change, current):
            raise PendingIssuanceError("a file changed externally and cannot be restored safely")
        needing_restore.append(change)
    for change in needing_restore:
        if not _written(change, snapshot_output(change.before.path)):
            raise PendingIssuanceError("a file changed during CA recovery")
        restore_managed_path(change.before)
        if snapshot_output(change.before.path) != change.before:
            raise PendingIssuanceError("CA recovery did not restore the expected file")
    restore_managed_path(ManagedPathSnapshot(path=pending_path(ca), kind="missing"))


def commit_issuance(
    ca: WebminCA, unit: str, cn: str, serial_filename: str, changes: tuple[Change, ...],
    *, crl: Change | None = None, before_publish: Callable[[], None] | None = None,
    finish: Callable[[], None] | None = None,
) -> None:
    """Journal reversible files first. A renewal's last, irreversible write is the CRL."""
    if crl is not None:
        if (not before_publish or not finish or crl.before.kind != "file"
                or not crl.data or crl.data == crl.before.data):
            raise PendingIssuanceError("invalid renewal commit")
        changes = (*changes, crl)
    if len({c.before.path for c in changes}) != len(changes):
        raise PendingIssuanceError("overlapping issuance targets")
    if load_pending(ca) is not None:
        raise PendingIssuanceError("a previous issuance needs recovery")
    if any(snapshot_output(change.before.path) != change.before for change in changes):
        raise PendingIssuanceError("a planned file changed before issuance")
    pending = PendingIssuance(unit, cn, serial_filename, tuple(change.recovery() for change in changes),
                              renewal=crl is not None)
    marker = pending_path(ca)
    ensure_managed_file(marker, _serialize(pending), mode=0o600)
    if load_pending(ca) != pending:
        raise PendingIssuanceError("CA recovery record did not verify")
    try:
        for change in changes:
            if change is crl and before_publish is not None:
                for prior in pending.changes[:-1]:
                    if not _written(prior, snapshot_output(prior.before.path)):
                        raise PendingIssuanceError("renewal file changed before publication")
                before_publish()
            _write(change)
        _verify_outputs(pending)
        if finish is not None:
            finish()
        restore_managed_path(ManagedPathSnapshot(path=marker, kind="missing"))
    except BaseException:
        _rollback(ca, pending)
        raise


def recover_issuance(
    ca: WebminCA, expected: PendingIssuance, typed_cn: str, allowed_paths: set[Path],
    *, finish: Callable[[], None] | None = None,
) -> bool:
    """An explicit local rollback must match the exact CN and approved paths."""
    if typed_cn != expected.common_name:
        raise PendingIssuanceError("exact client common name was not confirmed")
    if {change.before.path for change in expected.changes} - allowed_paths:
        raise PendingIssuanceError("recovery paths do not belong to this OpenVPN client")
    with issuance_lock(ca):
        if load_pending(ca) != expected:
            raise PendingIssuanceError("CA recovery record changed")
        if _published(expected):
            if finish is None:
                raise PendingIssuanceError("missing renewal verification")
            _verify_outputs(expected)
            finish()
            restore_managed_path(ManagedPathSnapshot(path=pending_path(ca), kind="missing"))
            return True
        _rollback(ca, expected)
        return False
