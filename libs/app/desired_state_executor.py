"""SysApps host-side orchestration for the reusable JBLibs Desired-State Core.

This module owns host policy around a desired-state document: safe loading,
plan rendering, execution risk gates, a dedicated headless apply lock and
redacted audit events. It deliberately does not provide any generic shell
capability. Concrete system handlers are registered by owning SysApps
capabilities in later phases.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
from types import MappingProxyType
from typing import Any, Iterator, Mapping, Protocol
import uuid

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    DesiredStateDocument,
    DesiredStateHandlerError,
    HandlerRegistry,
    Operation,
    Plan,
    Planner,
    ResourceStore,
    parse_document,
    parse_json,
)


MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
DEFAULT_APPLY_LOCK = Path("/run/jb_sys_apps/desired_state.lock")
DEFAULT_AUDIT_LOG = Path("/var/log/jb_sys_apps/desired_state_audit.jsonl")
AUDIT_VERSION = 1


class DesiredStateRunError(RuntimeError):
    """Base error for SysApps desired-state orchestration."""


class DesiredStateSourceError(DesiredStateRunError):
    """The source document could not be read safely."""


class DesiredStatePolicyError(DesiredStateRunError):
    """A plan is not allowed by the selected execution policy."""


class DesiredStateApplyError(DesiredStateRunError):
    """Apply/verify failed; rollback details are available to the caller."""

    def __init__(
        self,
        message: str,
        *,
        rollback_errors: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.rollback_errors = rollback_errors


class DesiredStateBusyError(DesiredStateRunError):
    """Another desired-state Apply owns the host executor lock."""


class DesiredStateAuditError(DesiredStateRunError):
    """An audit event could not be persisted safely."""


@dataclass(frozen=True)
class LoadedDocument:
    document: DesiredStateDocument
    source: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class PlanReport:
    loaded: LoadedDocument
    plan: Plan

    @property
    def changed_count(self) -> int:
        return sum(1 for item in self.plan.changes if item.changed)

    @property
    def guarded_count(self) -> int:
        return sum(
            1
            for item in self.plan.changes
            if item.changed and item.risk is ChangeRisk.GUARDED
        )

    @property
    def destructive_count(self) -> int:
        return sum(
            1
            for item in self.plan.changes
            if item.changed and item.risk is ChangeRisk.DESTRUCTIVE
        )


@dataclass(frozen=True)
class ApplyPolicy:
    allow_guarded: bool = False
    allow_destructive: bool = False


@dataclass(frozen=True)
class ExecutionContext:
    run_id: str
    device_id: str
    document_sha256: str
    source: str
    facts: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "facts",
            MappingProxyType(dict(self.facts)),
        )


@dataclass(frozen=True)
class ApplyResult:
    run_id: str
    status: str
    applied_operation_ids: tuple[str, ...]
    rolled_back_operation_ids: tuple[str, ...] = ()


class ExecutionHandler(Protocol):
    capability: str

    def snapshot(
        self,
        operation: Operation,
        change: Change,
        *,
        context: ExecutionContext,
        resources: ResourceStore,
    ) -> Any:
        ...

    def precondition(
        self,
        operation: Operation,
        change: Change,
        snapshot: Any,
        *,
        context: ExecutionContext,
        resources: ResourceStore,
    ) -> bool:
        ...

    def apply(
        self,
        operation: Operation,
        change: Change,
        *,
        context: ExecutionContext,
        resources: ResourceStore,
    ) -> None:
        ...

    def verify(
        self,
        operation: Operation,
        change: Change,
        *,
        context: ExecutionContext,
        resources: ResourceStore,
    ) -> bool:
        ...

    def rollback(
        self,
        operation: Operation,
        change: Change,
        snapshot: Any,
        *,
        context: ExecutionContext,
        resources: ResourceStore,
    ) -> None:
        ...


def _safe_read_regular_file(
    path: Path,
    *,
    max_bytes: int = MAX_DOCUMENT_BYTES,
) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DesiredStateSourceError(
            f"Cannot open desired-state document {path}: {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DesiredStateSourceError(
                f"Desired-state source is not a regular file: {path}"
            )
        if st.st_size > max_bytes:
            raise DesiredStateSourceError(
                f"Desired-state document exceeds {max_bytes} bytes: {path}"
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise DesiredStateSourceError(
                    f"Desired-state document exceeds {max_bytes} bytes: {path}"
                )
        return b"".join(chunks)
    finally:
        os.close(fd)


def loaded_document_from_mapping(
    raw: Mapping[str, Any],
    *,
    source: str = "<memory>",
) -> LoadedDocument:
    """Build a deterministic in-memory document with the same hash contract.

    Canonical UTF-8 JSON bytes are used only for identity/hash bookkeeping; the
    typed parser still receives the original mapping.
    """
    try:
        payload = (
            json.dumps(
                raw,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DesiredStateSourceError(
            "Desired-state mapping is not JSON serializable."
        ) from exc
    if len(payload) > MAX_DOCUMENT_BYTES:
        raise DesiredStateSourceError(
            f"Desired-state document exceeds {MAX_DOCUMENT_BYTES} bytes."
        )
    document = parse_document(raw, source=source)
    return LoadedDocument(
        document=document,
        source=source,
        sha256=hashlib.sha256(payload).hexdigest(),
        size_bytes=len(payload),
    )


def load_document_file(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_DOCUMENT_BYTES,
) -> LoadedDocument:
    source_path = Path(path)
    raw = _safe_read_regular_file(source_path, max_bytes=max_bytes)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DesiredStateSourceError(
            f"Desired-state document is not UTF-8: {source_path}"
        ) from exc

    document = parse_json(text, source=str(source_path))
    return LoadedDocument(
        document=document,
        source=str(source_path),
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
    )


def build_plan_report(
    loaded: LoadedDocument,
    *,
    registry: HandlerRegistry,
    device_id: str,
    facts: Mapping[str, Any] | None = None,
) -> PlanReport:
    try:
        plan = Planner(registry).plan(
            loaded.document,
            device_id=device_id,
            facts={} if facts is None else facts,
        )
    except DesiredStateHandlerError as exc:
        raise DesiredStateRunError(str(exc)) from exc
    return PlanReport(loaded=loaded, plan=plan)


def inspect_document(
    loaded: LoadedDocument,
    *,
    device_id: str,
) -> dict[str, Any]:
    operations = loaded.document.operations_for(device_id)
    return {
        "source": loaded.source,
        "sha256": loaded.sha256,
        "size_bytes": loaded.size_bytes,
        "format": loaded.document.format_name,
        "version": loaded.document.version,
        "device_id": device_id,
        "target_blocks": len(loaded.document.targets),
        "resource_names": list(loaded.document.resources.names()),
        "operations": [
            {
                "id": item.operation_id,
                "capability": item.capability,
                "action": item.action,
                "subject": item.subject,
            }
            for item in operations
        ],
    }


def plan_public_dict(report: PlanReport) -> dict[str, Any]:
    """Return a redacted plan representation.

    before/after values and operation params are intentionally excluded: a
    capability may inspect secrets locally even though audit/preview output must
    never serialize them by default.
    """
    return {
        "source": report.loaded.source,
        "sha256": report.loaded.sha256,
        "size_bytes": report.loaded.size_bytes,
        "device_id": report.plan.device_id,
        "operation_count": len(report.plan.operations),
        "changed_count": report.changed_count,
        "guarded_count": report.guarded_count,
        "destructive_count": report.destructive_count,
        "changes": [
            {
                "operation_id": item.operation_id,
                "capability": item.capability,
                "action": item.action,
                "subject": item.subject,
                "risk": item.risk.value,
                "changed": item.changed,
                "reason": item.reason,
            }
            for item in report.plan.changes
        ],
    }


def render_plan_text(report: PlanReport) -> str:
    lines = [
        f"Desired-State plan for {report.plan.device_id}",
        f"Source: {report.loaded.source}",
        f"SHA-256: {report.loaded.sha256}",
        (
            "Operations: "
            f"{len(report.plan.operations)}, changes: {report.changed_count}, "
            f"guarded: {report.guarded_count}, destructive: {report.destructive_count}"
        ),
    ]
    for item in report.plan.changes:
        marker = "CHANGE" if item.changed else "OK"
        reason = f" - {item.reason}" if item.reason else ""
        lines.append(
            f"[{marker}/{item.risk.value}] {item.operation_id} "
            f"{item.capability}.{item.action} {item.subject}{reason}".rstrip()
        )
    return "\n".join(lines)


def _check_policy(plan: Plan, policy: ApplyPolicy) -> None:
    for change in plan.changes:
        if not change.changed:
            continue
        if change.risk is ChangeRisk.DESTRUCTIVE and not policy.allow_destructive:
            raise DesiredStatePolicyError(
                f"Destructive change requires explicit permission: {change.operation_id}"
            )
        if change.risk is ChangeRisk.GUARDED and not policy.allow_guarded:
            raise DesiredStatePolicyError(
                f"Guarded change requires explicit permission: {change.operation_id}"
            )


def _execution_handler(
    registry: HandlerRegistry,
    capability: str,
) -> ExecutionHandler:
    try:
        handler = registry.get(capability)
    except DesiredStateHandlerError as exc:
        raise DesiredStateRunError(str(exc)) from exc

    required = ("snapshot", "precondition", "apply", "verify", "rollback")
    missing = [name for name in required if not callable(getattr(handler, name, None))]
    if missing:
        raise DesiredStateRunError(
            f"Capability {capability!r} has no execution contract: "
            + ", ".join(missing)
        )
    return handler  # type: ignore[return-value]


@contextmanager
def exclusive_apply_lock(
    path: Path = DEFAULT_APPLY_LOCK,
) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise DesiredStateBusyError(
            f"Cannot open desired-state apply lock {path}: {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DesiredStateBusyError(
                f"Desired-state apply lock is not a regular file: {path}"
            )
        if st.st_uid != os.geteuid():
            raise DesiredStateBusyError(
                f"Desired-state apply lock has unexpected owner UID {st.st_uid}: {path}"
            )
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise DesiredStateBusyError(
                "Another desired-state Apply is already running."
            ) from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


class JsonlAuditWriter:
    def __init__(self, path: Path = DEFAULT_AUDIT_LOG) -> None:
        self.path = path

    def write(self, record: Mapping[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = (
            json.dumps(
                dict(record),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise DesiredStateAuditError(
                f"Cannot open desired-state audit log {self.path}: {exc}"
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise DesiredStateAuditError(
                    f"Desired-state audit path is not a regular file: {self.path}"
                )
            if st.st_uid != os.geteuid():
                raise DesiredStateAuditError(
                    f"Desired-state audit log has unexpected owner UID {st.st_uid}: "
                    f"{self.path}"
                )
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
            os.fsync(fd)
        except OSError as exc:
            raise DesiredStateAuditError(
                f"Cannot persist desired-state audit event: {exc}"
            ) from exc
        finally:
            os.close(fd)


def _audit_record(
    report: PlanReport,
    *,
    run_id: str,
    status: str,
    error_type: str = "",
    rollback_error_types: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "audit_version": AUDIT_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "mode": "apply",
        "status": status,
        "source": report.loaded.source,
        "document_sha256": report.loaded.sha256,
        "device_id": report.plan.device_id,
        # Never persist arbitrary handler exception text: it may accidentally
        # contain a secret inspected by a capability.
        "error_type": error_type,
        "rollback_error_types": list(rollback_error_types),
        "plan": plan_public_dict(report),
    }


def apply_plan(
    report: PlanReport,
    *,
    registry: HandlerRegistry,
    policy: ApplyPolicy,
    facts: Mapping[str, Any] | None = None,
    audit: JsonlAuditWriter | None = None,
    lock_path: Path = DEFAULT_APPLY_LOCK,
) -> ApplyResult:
    """Apply an already-built plan through explicit execution handlers.

    No production capability is registered by this module. Consumers must
    provide handlers that implement snapshot/apply/verify/rollback. All risk
    gates and handler contracts are validated before the first mutation.
    """
    _check_policy(report.plan, policy)
    changed = tuple(item for item in report.plan.changes if item.changed)
    operation_by_id = {
        operation.operation_id: operation
        for operation in report.plan.operations
    }

    handlers: dict[int, ExecutionHandler] = {}
    for index, change in enumerate(changed):
        if change.operation_id not in operation_by_id:
            raise DesiredStateRunError(
                f"Plan change references unknown operation: {change.operation_id}"
            )
        handlers[index] = _execution_handler(
            registry,
            change.capability,
        )

    run_id = uuid.uuid4().hex
    context = ExecutionContext(
        run_id=run_id,
        device_id=report.plan.device_id,
        document_sha256=report.loaded.sha256,
        source=report.loaded.source,
        facts={} if facts is None else facts,
    )
    writer = audit or JsonlAuditWriter()

    applied_indices: list[int] = []
    rollback_attempts: list[str] = []
    snapshots: dict[int, Any] = {}

    with exclusive_apply_lock(lock_path):
        for index, change in enumerate(changed):
            operation = operation_by_id[change.operation_id]
            handler = handlers[index]
            snapshots[index] = handler.snapshot(
                operation,
                change,
                context=context,
                resources=report.loaded.document.resources,
            )

        # Capability-specific optimistic guard: the snapshot is captured while
        # the executor lock is held and must still satisfy the planned Change.
        # This prevents applying a preview against state that changed in between.
        for index, change in enumerate(changed):
            operation = operation_by_id[change.operation_id]
            handler = handlers[index]
            if not handler.precondition(
                operation,
                change,
                snapshots[index],
                context=context,
                resources=report.loaded.document.resources,
            ):
                raise DesiredStatePolicyError(
                    f"Desired-state precondition changed: {change.operation_id}"
                )

        writer.write(
            _audit_record(
                report,
                run_id=run_id,
                status="APPLYING",
            )
        )

        active_index: int | None = None
        try:
            for index, change in enumerate(changed):
                active_index = index
                operation = operation_by_id[change.operation_id]
                handler = handlers[index]
                handler.apply(
                    operation,
                    change,
                    context=context,
                    resources=report.loaded.document.resources,
                )
                applied_indices.append(index)
                if not handler.verify(
                    operation,
                    change,
                    context=context,
                    resources=report.loaded.document.resources,
                ):
                    raise DesiredStateApplyError(
                        f"Verification failed for {change.operation_id}"
                    )

            # Audit completion is part of the transaction boundary. If the
            # final durable event cannot be written, reverse the mutations.
            writer.write(
                _audit_record(
                    report,
                    run_id=run_id,
                    status="APPLIED",
                )
            )
        except Exception as exc:
            rollback_indices = list(applied_indices)
            if (
                active_index is not None
                and active_index not in rollback_indices
                and active_index in snapshots
            ):
                rollback_indices.append(active_index)

            rollback_errors: list[str] = []
            rollback_error_types: list[str] = []
            for index in reversed(rollback_indices):
                change = changed[index]
                operation = operation_by_id[change.operation_id]
                handler = handlers[index]
                try:
                    handler.rollback(
                        operation,
                        change,
                        snapshots[index],
                        context=context,
                        resources=report.loaded.document.resources,
                    )
                    rollback_attempts.append(change.operation_id)
                except Exception as rollback_exc:
                    rollback_errors.append(
                        f"{change.operation_id}: {rollback_exc}"
                    )
                    rollback_error_types.append(
                        f"{change.operation_id}:{type(rollback_exc).__name__}"
                    )

            status = "ROLLED_BACK" if not rollback_errors else "ROLLBACK_FAILED"
            try:
                writer.write(
                    _audit_record(
                        report,
                        run_id=run_id,
                        status=status,
                        error_type=type(exc).__name__,
                        rollback_error_types=tuple(rollback_error_types),
                    )
                )
            except DesiredStateAuditError as audit_exc:
                rollback_errors.append(f"audit: {audit_exc}")

            raise DesiredStateApplyError(
                f"Desired-state Apply failed: {exc}",
                rollback_errors=tuple(rollback_errors),
            ) from exc

    return ApplyResult(
        run_id=run_id,
        status="APPLIED",
        applied_operation_ids=tuple(
            changed[index].operation_id for index in applied_indices
        ),
        rolled_back_operation_ids=tuple(rollback_attempts),
    )
