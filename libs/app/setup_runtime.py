"""One-time finalization for the immutable 2.26.20 and .21 schedulers."""
from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path

from libs.app.hub.release_compatibility import _git
from libs.app.hub.sync_lock import _lock_path
from libs.app.runtime_lock import _flock_owner_pid, _scheduled_owner, owner_still_matches, try_acquire_interactive_lock
from libs.app.scheduler_state import PendingInstall, load_pending
from libs.app.scheduled_release import _requirements
from libs.app.scheduled_runtime import (
    ScheduledRuntime, ScheduledRuntimeError, _stable_interpreter, _trusted_dir, installed_environment,
)

# Only these installed clients use the old hand-off. In particular a .22
# updater verifying another release must never enter this migration.
_DIRECT = "ecb4706f91eccb59d422f2d3166af71b270961ae"
_STAGED = frozenset({"37e3fd3a23cf86101a4e928e83775a42e25ae000", "8bb2989a080ad001508ec7e9e0704a1e5e666237"})


def setup_locks() -> Callable[[], None]:
    """The calling scheduler must remain the owner of both locks."""
    lock, owner = try_acquire_interactive_lock()
    if lock is not None:
        lock.close()
        raise ScheduledRuntimeError("No parent scheduler.")
    parent = os.getppid()
    if (owner is None or not owner.metadata_valid or parent <= 1 or owner.identity.pid != parent
            or not _scheduled_owner(owner) or not owner_still_matches(owner)
            or _flock_owner_pid(_lock_path().lstat()) != parent):
        raise ScheduledRuntimeError("Unverified parent scheduler.")

    def recheck() -> None:
        if (os.getppid() != parent or not owner_still_matches(owner)
                or _flock_owner_pid(_lock_path().lstat()) != parent):
            raise ScheduledRuntimeError("Parent scheduler lost its locks.")

    return recheck


def _current_stage(root: Path, source: Path, sha: str, *, moved: bool = False) -> Path:
    """Identify only the running .21 transaction, never an old runtime by glob."""
    area = source.parent
    checkout = area / "checkout"
    for directory in (area, checkout, checkout / ".git"):
        _trusted_dir(directory)
    expected = {"checkout", "requirements.txt", "venv"}
    if not moved:
        expected.add("previous")
    if (source == root / "venv310" or area.parent != root / ".git"
            or {p.name for p in area.iterdir()} != expected
            or _git(checkout, "rev-parse", "HEAD").decode("ascii").strip() != sha):
        raise ScheduledRuntimeError("Unexpected scheduler transaction.")
    return area


def _physical_check(rt: ScheduledRuntime, pins: str) -> None:
    if installed_environment(rt.root) != rt.live or rt.usable_python() is None:
        raise ScheduledRuntimeError("Expected a healthy physical venv310.")
    rt.check_installed_pins(rt.live / "bin/python", pins)


def verify_physical_install(root: Path, sha: str) -> None:
    """A direct upgrade already runs in a fresh process in the final venv."""
    rt = ScheduledRuntime(root)
    try:
        _physical_check(rt, _requirements(root, sha))
    finally:
        rt.discard()


def finish_legacy_install(root: Path, pending: PendingInstall, verify: Callable[[], bool]) -> None:
    """Complete an active install before reporting success to the old parent.

    2.26.20 reuses the installed venv. 2.26.21 moved the original into
    its own transaction before it started setup. The pins are identical.
    Put the real directory back, or materialize an existing legacy link.
    """
    if pending.before_sha != _DIRECT and pending.before_sha not in _STAGED:
        raise ScheduledRuntimeError("Unsupported transition.")
    if (os.geteuid() != 0 or root != Path.cwd() or load_pending() != pending
            or _git(root, "rev-parse", "HEAD").decode("ascii").strip() != pending.target_sha):
        raise ScheduledRuntimeError("Installation identity changed.")
    pins = _requirements(root, pending.target_sha)
    if _requirements(root, pending.before_sha) != pins:
        raise ScheduledRuntimeError("The bridge requires unchanged packages.")
    recheck = setup_locks()
    rt = ScheduledRuntime(root)
    stage: Path | None = None
    restored: os.stat_result | None = None
    try:
        if rt.original is None or rt.original == rt.live:
            raise ScheduledRuntimeError("Expected an active legacy link.")
        if pending.before_sha in _STAGED:
            stage = _current_stage(root, rt.original, pending.target_sha)
            previous = stage / "previous"
            original = installed_environment(root, entry=previous)
            if original is None or original == rt.original:
                raise ScheduledRuntimeError("Unexpected original environment.")
            if original == previous:
                restored_meta = previous.lstat()
                rt.live.rename(rt.previous)
                previous.rename(rt.live)
                restored = restored_meta
        if rt.live.is_symlink():
            rt.prepare_legacy_payload(pins, _stable_interpreter(root), installed=stage is None)
            rt.activate()
        _physical_check(rt, pins)
        if not verify():
            raise ScheduledRuntimeError("Physical runtime did not pass fresh verification.")
        recheck()
        if load_pending() != pending:
            raise ScheduledRuntimeError("Pending install changed.")
        if stage is not None:
            # This is the last reversible step. The parent only discards the
            # temporary checkout after we return. Never sweep historical data.
            _current_stage(root, rt.original, pending.target_sha, moved=restored is not None)
            stage.rename(rt.area / "completed")
    except BaseException:
        if restored is not None and stage is not None:
            if not os.path.samestat(restored, rt.live.lstat()) or os.path.lexists(stage / "previous"):
                raise ScheduledRuntimeError("Unexpected environment during restore.")
            rt.live.rename(stage / "previous")
        rt.restore()
        rt.discard()
        raise
    rt.retain_runtime()
