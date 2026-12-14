"""Typed Desired-State handlers for one managed filesystem leaf.

The handlers deliberately expose only ensure semantics. They compose the shared
JBLibs managed_fs transaction boundary and never provide recursive tree sync,
delete, shell execution, or implicit parent creation.
"""
from __future__ import annotations

from dataclasses import dataclass
import grp
import hashlib
from pathlib import Path
import pwd
import re
from typing import Any, Mapping

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceEncoding,
    ResourceStore,
)
from libs.JBLibs.managed_fs import (
    ManagedFsError,
    ManagedPathSnapshot,
    ensure_managed_directory,
    ensure_managed_file,
    restore_managed_path,
    snapshot_managed_path,
)


FILE_CAPABILITY = "filesystem.file"
DIRECTORY_CAPABILITY = "filesystem.directory"
_MODE_RE = re.compile(r"^[0-7]{3,4}$")


class FilesystemHandlerError(RuntimeError):
    pass


@dataclass(frozen=True)
class _PlanState:
    kind: str
    mode: int | None
    uid: int | None
    gid: int | None
    sha256: str = ""
    size: int = 0


@dataclass(frozen=True)
class _DesiredState:
    kind: str
    path: Path
    mode: int
    uid: int
    gid: int
    owner: str
    group: str
    resource: str = ""
    sha256: str = ""
    size: int = 0


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise FilesystemHandlerError(f"{label} must be an object.")
    return value


def _reject_extra(
    item: Mapping[str, Any],
    allowed: set[str],
    label: str,
) -> None:
    extra = set(item) - allowed
    if extra:
        raise FilesystemHandlerError(
            f"Unsupported {label} fields: " + ", ".join(sorted(extra))
        )


def _absolute_path(raw: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise FilesystemHandlerError("filesystem subject must be an absolute path.")
    value = Path(raw.strip())
    if not value.is_absolute() or value == Path("/"):
        raise FilesystemHandlerError(
            "filesystem subject must be an absolute non-root path."
        )
    if any(part in {".", ".."} for part in value.parts):
        raise FilesystemHandlerError(
            "filesystem subject must not contain dot traversal."
        )
    return value


def _mode(raw: Any) -> int:
    if not isinstance(raw, str) or _MODE_RE.fullmatch(raw.strip()) is None:
        raise FilesystemHandlerError(
            "mode must be an octal string such as '0644' or '0750'."
        )
    value = int(raw, 8)
    if value > 0o777:
        raise FilesystemHandlerError("mode must contain only rwx permission bits.")
    return value


def _identity(raw: Any, label: str) -> tuple[str, int]:
    if not isinstance(raw, str) or not raw.strip():
        raise FilesystemHandlerError(f"{label} must be a non-empty name.")
    name = raw.strip()
    try:
        if label == "owner":
            return name, int(pwd.getpwnam(name).pw_uid)
        return name, int(grp.getgrnam(name).gr_gid)
    except KeyError as exc:
        raise FilesystemHandlerError(
            f"Destination {label} does not exist: {name}"
        ) from exc


def _file_bytes(name: str, resources: ResourceStore) -> bytes:
    try:
        resource = resources.get(name)
    except Exception as exc:
        raise FilesystemHandlerError(
            f"Unknown filesystem file resource: {name}"
        ) from exc
    if resource.encoding is ResourceEncoding.REFERENCE:
        raise FilesystemHandlerError(
            "External-reference file resources require a dedicated resolver; "
            "filesystem.file will not fetch them implicitly."
        )
    try:
        return resource.as_bytes()
    except Exception as exc:
        raise FilesystemHandlerError(
            f"Cannot decode filesystem file resource {name!r}."
        ) from exc


def _desired(
    operation: Operation,
    resources: ResourceStore,
    *,
    kind: str,
) -> _DesiredState:
    if operation.action != "ensure":
        raise FilesystemHandlerError(
            f"{operation.capability} supports only action='ensure'."
        )
    path = _absolute_path(operation.subject)
    params = _mapping(operation.params, "filesystem params")
    allowed = {"mode", "owner", "group"}
    if kind == "file":
        allowed.add("resource")
    _reject_extra(params, allowed, "filesystem params")

    mode = _mode(params.get("mode"))
    owner, uid = _identity(params.get("owner"), "owner")
    group, gid = _identity(params.get("group"), "group")

    if kind == "directory":
        return _DesiredState(
            kind="directory",
            path=path,
            mode=mode,
            uid=uid,
            gid=gid,
            owner=owner,
            group=group,
        )

    resource_raw = params.get("resource")
    if not isinstance(resource_raw, str) or not resource_raw.strip():
        raise FilesystemHandlerError(
            "filesystem.file requires a named resource."
        )
    resource_name = resource_raw.strip()
    payload = _file_bytes(resource_name, resources)
    return _DesiredState(
        kind="file",
        path=path,
        mode=mode,
        uid=uid,
        gid=gid,
        owner=owner,
        group=group,
        resource=resource_name,
        sha256=hashlib.sha256(payload).hexdigest(),
        size=len(payload),
    )


def _plan_state(snapshot: ManagedPathSnapshot) -> _PlanState:
    return _PlanState(
        kind=snapshot.kind,
        mode=snapshot.mode,
        uid=snapshot.uid,
        gid=snapshot.gid,
        sha256=snapshot.sha256 if snapshot.kind == "file" else "",
        size=snapshot.size if snapshot.kind == "file" else 0,
    )


def _current(path: Path) -> _PlanState:
    try:
        return _plan_state(snapshot_managed_path(path))
    except ManagedFsError as exc:
        raise FilesystemHandlerError(
            f"Cannot safely inspect managed filesystem path: {type(exc).__name__}"
        ) from exc


def _desired_plan_state(desired: _DesiredState) -> _PlanState:
    return _PlanState(
        kind=desired.kind,
        mode=desired.mode,
        uid=desired.uid,
        gid=desired.gid,
        sha256=desired.sha256,
        size=desired.size,
    )


def _plan(
    operation: Operation,
    *,
    resources: ResourceStore,
    kind: str,
) -> tuple[Change, ...]:
    desired = _desired(operation, resources, kind=kind)
    current = _current(desired.path)
    if current.kind not in {"missing", kind}:
        raise FilesystemHandlerError(
            f"Refusing to replace existing {current.kind} with managed {kind}."
        )
    after = _desired_plan_state(desired)
    changed = current != after
    fields: list[str] = []
    if current.kind != after.kind:
        fields.append("create")
    else:
        if current.mode != after.mode:
            fields.append("mode")
        if current.uid != after.uid or current.gid != after.gid:
            fields.append("ownership")
        if kind == "file" and (
            current.sha256 != after.sha256 or current.size != after.size
        ):
            fields.append("content")
    return (
        Change(
            operation_id=operation.operation_id,
            capability=operation.capability,
            action=operation.action,
            subject=operation.subject,
            before=current,
            after=after,
            risk=ChangeRisk.GUARDED,
            reason=(
                f"{kind} drift: " + ", ".join(fields)
                if changed
                else f"{kind} already matches desired state"
            ),
            changed=changed,
        ),
    )


class _BaseFilesystemHandler:
    kind = ""

    def plan(
        self,
        operation: Operation,
        *,
        context: PlanContext,
        resources: ResourceStore,
    ) -> tuple[Change, ...]:
        return _plan(operation, resources=resources, kind=self.kind)

    def snapshot(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> ManagedPathSnapshot:
        try:
            return snapshot_managed_path(_absolute_path(operation.subject))
        except ManagedFsError as exc:
            raise FilesystemHandlerError(
                f"Cannot snapshot managed filesystem path: {type(exc).__name__}"
            ) from exc

    def precondition(
        self,
        operation: Operation,
        change: Change,
        snapshot: ManagedPathSnapshot,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        if not isinstance(snapshot, ManagedPathSnapshot):
            return False
        return _plan_state(snapshot) == change.before

    def apply(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        desired = _desired(operation, resources, kind=self.kind)
        try:
            if self.kind == "file":
                ensure_managed_file(
                    desired.path,
                    _file_bytes(desired.resource, resources),
                    mode=desired.mode,
                    uid=desired.uid,
                    gid=desired.gid,
                )
            else:
                ensure_managed_directory(
                    desired.path,
                    mode=desired.mode,
                    uid=desired.uid,
                    gid=desired.gid,
                )
        except ManagedFsError as exc:
            raise FilesystemHandlerError(
                f"Managed filesystem Apply failed: {type(exc).__name__}"
            ) from exc

    def verify(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        try:
            desired = _desired(operation, resources, kind=self.kind)
            return _current(desired.path) == _desired_plan_state(desired)
        except FilesystemHandlerError:
            return False

    def rollback(
        self,
        operation: Operation,
        change: Change,
        snapshot: ManagedPathSnapshot,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        if not isinstance(snapshot, ManagedPathSnapshot):
            raise FilesystemHandlerError("Invalid filesystem rollback snapshot.")
        try:
            restore_managed_path(snapshot)
        except ManagedFsError as exc:
            raise FilesystemHandlerError(
                f"Managed filesystem rollback failed: {type(exc).__name__}"
            ) from exc


class FilesystemFileHandler(_BaseFilesystemHandler):
    capability = FILE_CAPABILITY
    kind = "file"


class FilesystemDirectoryHandler(_BaseFilesystemHandler):
    capability = DIRECTORY_CAPABILITY
    kind = "directory"
