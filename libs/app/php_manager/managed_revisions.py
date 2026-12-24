"""Immutable PHP runtime trees behind a stable, ISPConfig-compatible prefix."""

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from libs.JBLibs.managed_fs import ensure_managed_directory

from .managed_install import ManagedInstallError
from .managed_inventory import ManagedPhp, RUNTIME_DIRS, _digest, _protected, managed_php
from .source_builds import SourceBuildProfile, source_build_profiles


def fingerprint(root: Path, names: tuple[str, ...]) -> str:
    """Bind all files and modes, including the native modules, to the reviewed tree."""
    digest = hashlib.sha256()
    if not _protected(root, stat.S_IFDIR):
        raise ManagedInstallError("unsafe_directory")

    def visit(path: Path) -> None:
        info = path.lstat()
        name = path.relative_to(root).as_posix()
        if info.st_uid != 0:
            raise ManagedInstallError("unsafe_directory")
        digest.update(os.fsencode(name) + b"\0" + str(info.st_mode).encode() + b"\0")
        if stat.S_ISLNK(info.st_mode) and name == "bin/phar" and path.readlink() == Path("phar.phar"):
            return
        if info.st_mode & 0o022:
            raise ManagedInstallError("unsafe_directory")
        if stat.S_ISDIR(info.st_mode):
            for member in sorted(path.iterdir()):
                visit(member)
        elif stat.S_ISREG(info.st_mode):
            digest.update(_digest(path).encode())
        else:
            raise ManagedInstallError("unsafe_directory")

    for name in names:
        visit(root / name)
    return digest.hexdigest()


@dataclass(frozen=True)
class BuildIdentity:
    """Full CLI hash for comparisons and an abbreviated, versioned label for menus."""

    build: ManagedPhp
    identity: str

    @property
    def label(self) -> str:
        return f"{self.build.version} · {self.identity[:12]}"

    @property
    def patch(self) -> int:
        return int(self.build.version.rsplit(".", 1)[1])

    @classmethod
    def from_record(cls, slot: ManagedPhp, info: object) -> "BuildIdentity":
        if not isinstance(info, dict) or info.get("schema") != "phpsys-installed/v1":
            raise ManagedInstallError("receipt_check")
        version = info.get("version")
        if not isinstance(version, str) or not version.startswith(slot.series + "."):
            raise ManagedInstallError("receipt_check")
        try:
            build = managed_php(version)
            identity = info.get("cli_sha256")
            if not isinstance(identity, str):
                raise ManagedInstallError("receipt_check")
            slot.payload(identity)
        except ValueError as exc:
            raise ManagedInstallError("receipt_check") from exc
        if build != replace(slot, version=version):
            raise ManagedInstallError("receipt_check")
        return cls(build, identity)


@dataclass(frozen=True)
class Revision(BuildIdentity):
    """Verified immutable tree with the matching patch's module and APCu contract."""

    profile: SourceBuildProfile
    receipt: bytes

    @property
    def reference(self) -> BuildIdentity:
        return BuildIdentity(self.build, self.identity)

    def activate(self, previous: "Revision") -> bytes:
        data = json.loads(self.receipt)
        data["previous"] = json.loads(previous.receipt)
        return (json.dumps(data, indent=2) + "\n").encode()


def revision(build: ManagedPhp, root: Path, receipt: bytes, *, stored: bool = False) -> Revision:
    info = json.loads(receipt)
    ref = BuildIdentity.from_record(build, info)
    if ref.build != build:
        raise ManagedInstallError("receipt_check")
    profile = next((p for p in source_build_profiles(include_previous=True)
                    if p.version == build.version), None)
    if profile is None:
        raise ManagedInstallError("unsupported_patch")
    info.pop("previous", None)
    tree = fingerprint(root, RUNTIME_DIRS)
    if ((stored or "tree_sha256" in info) and info.get("tree_sha256") != tree
            or info.get("cli_sha256") != _digest(root / "bin/php")
            or info.get("fpm_sha256") != _digest(root / "sbin/php-fpm")):
        raise ManagedInstallError("receipt_check")
    info["tree_sha256"] = tree
    return Revision(build, ref.identity, profile, json.dumps(info, sort_keys=True).encode())


def previous_revision(build: ManagedPhp, receipt: bytes) -> tuple[Path, Revision]:
    """Resolve the retained record against its own patch, restricting it to this service."""
    data = json.loads(receipt).get("previous")
    if not isinstance(data, dict):
        raise ManagedInstallError("no_previous")
    previous = BuildIdentity.from_record(build, data)
    root = build.payload(previous.identity)
    return root, revision(previous.build, root, json.dumps(data).encode(), stored=True)


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def point_current(build: ManagedPhp, target: Revision) -> None:
    """Publish one checked target by an atomic same-filesystem rename."""
    publish_link(build.current, build.payload(target.identity))


def publish_link(current: Path, destination: Path) -> None:
    with tempfile.TemporaryDirectory(dir=current.parent, prefix=".link-") as work:
        link = Path(work) / "current"
        link.symlink_to(destination, target_is_directory=True)
        link.replace(current)
        _sync(current.parent)


def prepare_store(build: ManagedPhp, candidate: Path, target: Revision) -> None:
    """Never overwrite a prior build, including one still serving requests."""
    for directory in (build.store.parent, build.store):
        if not os.path.lexists(directory):
            ensure_managed_directory(directory, mode=0o755, uid=0, gid=0)
        if not _protected(directory, stat.S_IFDIR):
            raise ManagedInstallError("unsafe_directory")
    destination = build.payload(target.identity)
    if os.path.lexists(destination):
        revision(target.build, destination, target.receipt, stored=True)
        return
    with tempfile.TemporaryDirectory(dir=build.store, prefix=".incoming-") as work:
        payload = Path(work) / "runtime"
        payload.mkdir()
        payload.chmod(0o755)
        for name in RUNTIME_DIRS:
            (candidate / name).rename(payload / name)
        revision(target.build, payload, target.receipt, stored=True)
        payload.rename(destination)
        _sync(build.store)


def restore_legacy(build: ManagedPhp, origin: Revision) -> None:
    """Reverse a first-time conversion, including a failure between directory moves."""
    source = build.payload(origin.identity)
    for name in reversed(RUNTIME_DIRS):
        entry = build.prefix / name
        saved = source / name
        if saved.is_dir():
            if entry.is_symlink() and entry.readlink() == Path("current") / name:
                entry.unlink()
            if os.path.lexists(entry):
                raise ManagedInstallError("rollback_incomplete")
            saved.rename(entry)
    build.current.unlink(missing_ok=True)
    source.rmdir()
    _sync(build.prefix)


def convert_legacy(build: ManagedPhp, origin: Revision) -> None:
    """Keep etc, var, all ISPConfig pool files and the existing unit in place."""
    target = build.payload(origin.identity)
    if os.path.lexists(target) or os.path.lexists(build.current):
        raise ManagedInstallError("occupied")
    target.mkdir(mode=0o755)
    try:
        target.chmod(0o755)
        point_current(build, origin)
        for name in RUNTIME_DIRS:
            entry = build.prefix / name
            entry.rename(target / name)
            entry.symlink_to(Path("current") / name, target_is_directory=True)
        _sync(target)
        _sync(build.prefix)
    except (Exception, KeyboardInterrupt):
        restore_legacy(build, origin)
        raise
