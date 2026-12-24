"""Immutable PHP runtime trees behind a stable, ISPConfig-compatible prefix."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from libs.JBLibs.managed_fs import ensure_managed_directory

from .managed_install import ManagedInstallError
from .managed_inventory import ManagedPhp, RUNTIME_DIRS, _digest, _protected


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
class Revision:
    identity: str
    receipt: bytes

    @property
    def label(self) -> str:
        data = json.loads(self.receipt)
        return f"{data['version']} · {self.identity[:12]}"

    def activate(self, previous: "Revision") -> bytes:
        data = json.loads(self.receipt)
        data["previous"] = json.loads(previous.receipt)
        return (json.dumps(data, indent=2) + "\n").encode()


def revision(build: ManagedPhp, root: Path, receipt: bytes, *, stored: bool = False) -> Revision:
    info = json.loads(receipt)
    if (not isinstance(info, dict) or info.get("schema") != "phpsys-installed/v1"
            or info.get("version") != build.version):
        raise ManagedInstallError("receipt_check")
    info.pop("previous", None)
    tree = fingerprint(root, RUNTIME_DIRS)
    if ((stored or "tree_sha256" in info) and info.get("tree_sha256") != tree
            or info.get("cli_sha256") != _digest(root / "bin/php")
            or info.get("fpm_sha256") != _digest(root / "sbin/php-fpm")):
        raise ManagedInstallError("receipt_check")
    info["tree_sha256"] = tree
    return Revision(info["cli_sha256"], json.dumps(info, sort_keys=True).encode())


def previous_record(build: ManagedPhp, receipt: bytes) -> tuple[Path, bytes]:
    data = json.loads(receipt).get("previous")
    if not isinstance(data, dict):
        raise ManagedInstallError("no_previous")
    return build.payload(data.get("cli_sha256", "")), json.dumps(data).encode()


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def point_current(build: ManagedPhp, target: Revision) -> None:
    """Publish one checked target by an atomic same-filesystem rename."""
    with tempfile.TemporaryDirectory(dir=build.prefix, prefix=".link-") as work:
        link = Path(work) / "current"
        link.symlink_to(build.payload(target.identity), target_is_directory=True)
        link.replace(build.current)
        _sync(build.prefix)


def prepare_store(build: ManagedPhp, candidate: Path, target: Revision) -> None:
    """Never overwrite a prior build, including one still serving requests."""
    for directory in (build.store.parent, build.store):
        if not os.path.lexists(directory):
            ensure_managed_directory(directory, mode=0o755, uid=0, gid=0)
        if not _protected(directory, stat.S_IFDIR):
            raise ManagedInstallError("unsafe_directory")
    destination = build.payload(target.identity)
    if os.path.lexists(destination):
        revision(build, destination, target.receipt, stored=True)
        return
    with tempfile.TemporaryDirectory(dir=build.store, prefix=".incoming-") as work:
        payload = Path(work) / "runtime"
        payload.mkdir()
        payload.chmod(0o755)
        for name in RUNTIME_DIRS:
            (candidate / name).rename(payload / name)
        revision(build, payload, target.receipt, stored=True)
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
