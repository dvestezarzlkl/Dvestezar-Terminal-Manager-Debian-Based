"""Review and atomically switch private modules while preserving local php.ini edits and the PHP build."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import stat
import tempfile

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_file, restore_managed_path, snapshot_managed_path,
)
from libs.app.runtime_lock import touch_runtime_operation

from .extension_templates import EXTENSIONS
from .managed_health import check_candidate, check_running
from .managed_jailkit import sync_slot
from .managed_install import ManagedInstallError, ManagedInstallPlan, managed_slot_lock, target_managed
from .managed_inventory import _digest, _protected
from .managed_modules import _FOLDER, _NAMES, _settings, prepare_directory, selection
from .managed_revisions import fingerprint
from .managed_update import ActiveRuntime, review_active
from .module_packages import ModuleBundle


@dataclass(frozen=True)
class ModuleState:
    directory: str
    modules: tuple[str, ...] = ()
    requested: tuple[str, ...] = ()
    versions: tuple[tuple[str, str], ...] = ()
    source: str = ""

    @property
    def label(self) -> str:
        return self.directory.removeprefix(_FOLDER + "-")[:12]


@dataclass(frozen=True)
class ModuleChange:
    plan: ManagedInstallPlan
    bundle: ModuleBundle | None
    original: ModuleState
    target: ModuleState
    ini: ManagedPathSnapshot
    payload: bytes
    configuration: str
    unit_hash: str
    receipt_hash: str
    pid: int
    enabled: bool
    sockets: tuple[str, ...]
    websites: tuple[str, ...] | None


def _state(config: Path, name: str) -> ModuleState:
    if name == "base":
        return ModuleState(name)
    manifest = config / name / "manifest.json"
    if not _protected(manifest, stat.S_IFREG) or manifest.stat().st_size > 65536:
        raise ManagedInstallError("module_changed")
    if name != _FOLDER and name != _FOLDER + "-" + _digest(manifest):
        raise ManagedInstallError("module_changed")
    data = json.loads(manifest.read_text(encoding="ascii"))
    names = tuple(data["files"])
    requested = tuple(data["requested"])
    if not names or not set(names) <= _NAMES or not set(requested) <= set(EXTENSIONS):
        raise ManagedInstallError("module_changed")
    return ModuleState(name, names, requested, tuple(
        (package["modules"][0], package["version"]) for package in data["packages"]
    ), data.get("source", "apt"))


def current_modules(plan: ManagedInstallPlan) -> tuple[ModuleState, bool]:
    """Report the last explicitly selected private module set, including RC.7 installations."""
    config = plan.build.prefix / "etc"
    name, previous = selection(snapshot_managed_path(config / "php.ini").data, config)
    return _state(config, name), previous is not None


def _block(prefix: Path, state: ModuleState, previous: str | None) -> bytes:
    if previous is None and state.directory == "base":
        return b""
    text = _settings(prefix, state.modules, state.directory)
    if previous is not None:
        text += f"; SysApps selection {state.directory} {previous}\n".encode("ascii")
    return text


def _compose(raw: bytes, old: bytes, new: bytes) -> bytes:
    if old:
        if raw.count(old) != 1:
            raise ManagedInstallError("module_changed")
        return raw.replace(old, new, 1)
    if b"; SysApps PHP modules" in raw or b"; SysApps selection " in raw:
        raise ManagedInstallError("module_changed")
    return raw + new


@contextmanager
def _review(plan: ManagedInstallPlan, bundle: ModuleBundle | None) -> Iterator[tuple[ModuleChange, ActiveRuntime, Path | None]]:
    live = review_active(plan, None)
    if json.loads(live.receipt.data).get("target", plan.artifact.target) != plan.artifact.target:
        raise ManagedInstallError("platform")
    if live.origin.build != plan.build:
        raise ManagedInstallError("unsupported_patch")
    prefix = plan.build.prefix
    config = prefix / "etc"
    ini = snapshot_managed_path(config / "php.ini")
    current, previous = selection(ini.data, config)
    original = _state(config, current)
    old = _block(prefix, original, previous)
    with tempfile.TemporaryDirectory(prefix=".php-modules-", dir=prefix.parent) as tmp:
        candidate: Path | None = None
        if bundle is None:
            if previous is None:
                raise ManagedInstallError("no_previous")
            target = _state(config, previous)
            root = config
            test = _compose(ini.data, old, _block(prefix, target, current))
        else:
            if not set(original.requested) <= set(bundle.plan.requested):
                raise ManagedInstallError("module_changed")
            scratch = Path(tmp)
            root = scratch / "etc"
            root.mkdir()
            staged = root / _FOLDER
            prepare_directory(plan, bundle, prefix, staged)
            identity = _FOLDER + "-" + _digest(staged / "manifest.json")
            candidate = root / identity
            staged.rename(candidate)
            target = _state(root, identity)
            if set(original.modules) - set(target.modules):
                raise ManagedInstallError("module_changed")
            if current == identity or (current != "base" and
                                       _digest(config / current / "manifest.json") == identity[-64:]):
                raise ManagedInstallError("modules_current")
            test = _compose(ini.data, old, _block(scratch, target, current))
        payload = _compose(ini.data, old, _block(prefix, target, current))
        check_candidate(live.origin, prefix, ini_bytes=test, module_root=root)
        touch_runtime_operation()
        yield ModuleChange(plan, bundle, original, target, ini, payload, live.configuration, live.unit_digest,
                           live.receipt.sha256, live.pid, live.enabled, live.sockets, live.websites), live, candidate


def review_modules(plan: ManagedInstallPlan, bundle: ModuleBundle | None) -> ModuleChange:
    """Preview a new module set or the previous set without touching the live configuration."""
    with _review(plan, bundle) as (change, _, _candidate):
        return change


def _restart(live: ActiveRuntime) -> None:
    if not live.service.restart():
        raise ManagedInstallError("service_start")
    check_running(live.origin, live.service, live.enabled, live.sockets, None)


def _switch(change: ModuleChange, live: ActiveRuntime, candidate: Path | None) -> None:
    prefix = change.plan.build.prefix
    if (fingerprint(prefix, ("etc",)) != change.configuration or _digest(change.plan.build.unit_file) != change.unit_hash
            or snapshot_managed_path(change.plan.build.receipt).sha256 != change.receipt_hash
            or change.ini != snapshot_managed_path(change.ini.path)
            or check_running(live.origin, live.service, live.enabled, live.sockets, None) != change.pid):
        raise ManagedInstallError("plan_changed")
    if candidate is not None:
        destination = prefix / "etc" / change.target.directory
        if destination.exists():
            if fingerprint(destination.parent, (destination.name,)) != fingerprint(candidate.parent, (candidate.name,)):
                raise ManagedInstallError("module_changed")
        else:
            candidate.rename(destination)
    # Validate the final absolute paths before the atomic php.ini replacement.
    check_candidate(live.origin, prefix, ini_bytes=change.payload)
    if snapshot_managed_path(change.ini.path) != change.ini:
        raise ManagedInstallError("plan_changed")
    try:
        ensure_managed_file(change.ini.path, change.payload, mode=change.ini.mode, uid=change.ini.uid, gid=change.ini.gid)
        _restart(live)
        if current_modules(change.plan)[0] != change.target:
            raise ManagedInstallError("module_changed")
        sync_slot(live.origin.build)
    except (Exception, KeyboardInterrupt) as failure:
        try:
            restore_managed_path(change.ini)
            _restart(live)
        except (Exception, KeyboardInterrupt) as error:
            raise ManagedInstallError("rollback_incomplete") from error
        raise ManagedInstallError("restored", change.original.label) from failure


def apply_modules(change: ModuleChange) -> None:
    """Rebuild the approved plan under the existing managed-slot lock and keep a local rollback."""
    plan = target_managed(change.plan.build.series)
    if plan != change.plan:
        raise ManagedInstallError("plan_changed")
    with managed_slot_lock(plan.build), _review(plan, change.bundle) as (fresh, live, candidate):
        if fresh != change:
            raise ManagedInstallError("plan_changed")
        _switch(fresh, live, candidate)
