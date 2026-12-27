"""Exact local rollback material for the PHP 8.2 APT retirement."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from libs.JBLibs.managed_fs import ensure_managed_directory, ensure_managed_file
from libs.app.runtime_lock import touch_runtime_operation

from .apt_review import _review, _run, read_apt_series
from .apt_runtime import ROOT
from .managed_install import ManagedInstallError, _MASKED_RUNTIME_ENV
from .managed_inventory import _protected
from .managed_revisions import _sync, fingerprint

REPACK = Path("/usr/bin/dpkg-repack")
ARCHIVES = ROOT / "backups"
Packages = tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Archive:
    """Immutable, private copies of the installed packages plus the operator's TSV."""

    digest: str
    packages: Packages

    @property
    def path(self) -> Path:
        if not re.fullmatch("[a-f0-9]{64}", self.digest):
            raise ManagedInstallError("apt_archive")
        return ARCHIVES / self.digest

    def files(self) -> tuple[str, ...]:
        """Validate ownership and content before any package operation."""
        if _fingerprint(self.path) != self.digest or (self.path / "packages.tsv").read_bytes() != _list(self.packages):
            raise ManagedInstallError("apt_archive")
        files = tuple(str(path) for path in sorted(self.path.glob("*.deb")))
        if not files or len(files) != len(self.packages):
            raise ManagedInstallError("apt_archive")
        return files


def _list(packages: Packages) -> bytes:
    return "".join(f"{name}\t{version}\n" for name, version in packages).encode()


def _fingerprint(path: Path) -> str:
    return fingerprint(path, tuple(sorted(item.name for item in path.iterdir())))


def _command(*args: str, folder: Path | None = None) -> str:
    """Run dpkg synchronously. Do not interrupt a database operation on a UI timeout."""
    result = subprocess.run(
        args, cwd=folder, env={**_MASKED_RUNTIME_ENV, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                               "DEBIAN_FRONTEND": "noninteractive"},
        stdin=subprocess.DEVNULL, capture_output=True, check=False,
    )
    if result.returncode:
        raise ManagedInstallError("apt_package_operation", f"{Path(args[0]).name} ({result.returncode})")
    return result.stdout.decode("utf-8", errors="replace")


def _names(packages: Packages) -> tuple[str, ...]:
    names = tuple(name for name, _ in packages)
    if (len(set(names)) != len(names) or not {"php8.2-cli", "php8.2-fpm"} <= set(names)
            or not all(re.fullmatch(r"php8\.2(?:-[a-z0-9.+-]+)?", name) for name in names)):
        raise ManagedInstallError("apt_package_set")
    return names


def check_removal(packages: Packages) -> None:
    """Only allow removal of this exact installed series. No upgrades or extra dependencies."""
    if not REPACK.is_file() or not _protected(REPACK, stat.S_IFREG):
        raise ManagedInstallError("apt_repack")
    names = _names(packages)
    snapshot = read_apt_series("8.2")
    if tuple(sorted(snapshot.installed.items())) != packages or _command("/usr/bin/dpkg", "--audit").strip():
        raise ManagedInstallError("apt_package_set")
    status = _command("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\n", *names)
    if [line.rstrip() for line in status.splitlines()] != ["ii"] * len(names):
        raise ManagedInstallError("apt_package_set")
    reviewed = _review(snapshot, {}, set(names), upgrade=False)
    if len(reviewed.operations) != len(names) or any(version is not None for _, version in reviewed.expected):
        raise ManagedInstallError("apt_package_set")
    _command("/usr/bin/dpkg", "--dry-run", "--remove", *names)


def archive(packages: Packages) -> Archive:
    """Create locally repacked .debs, verify their identities, then publish by digest."""
    names = _names(packages)
    if not os.path.lexists(ARCHIVES):
        ensure_managed_directory(ARCHIVES, mode=0o700, uid=0, gid=0)
    if not _protected(ARCHIVES, stat.S_IFDIR) or ARCHIVES.stat().st_mode & 0o077:
        raise ManagedInstallError("unsafe_directory")
    with tempfile.TemporaryDirectory(dir=ARCHIVES) as tmp:
        folder = Path(tmp) / "payload"
        folder.mkdir(mode=0o700)
        ensure_managed_file(folder / "packages.tsv", _list(packages), mode=0o600, uid=0, gid=0)
        _command(str(REPACK), *names, folder=folder)
        touch_runtime_operation()
        actual: list[tuple[str, str]] = []
        for deb in sorted(folder.glob("*.deb")):
            if not _protected(deb, stat.S_IFREG):
                raise ManagedInstallError("apt_archive")
            identity = _command("/usr/bin/dpkg-deb", "-W", "--showformat=${Package}\t${Version}", str(deb))
            name, _, version = identity.rstrip("\n").partition("\t")
            actual.append((name, version))
            with deb.open("rb") as stream:
                os.fsync(stream.fileno())
        if tuple(sorted(actual)) != packages:
            raise ManagedInstallError("apt_archive")
        result = Archive(_fingerprint(folder), packages)
        if not os.path.lexists(result.path):
            _sync(folder)
            folder.rename(result.path)
            _sync(ARCHIVES)
    _command("/usr/bin/dpkg", "--dry-run", "--install", *result.files())
    return result


def check_removed_packages() -> None:
    """Distinguish retained conffiles from a partially installed PHP 8.2 package."""
    states = _run("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}\n",
                  "php8.2", "php8.2-*", ok=(0, 1))
    if any(state not in ("not-installed", "config-files") for state in states.splitlines()):
        raise ManagedInstallError("apt_package_set")


def remove_packages(backup: Archive) -> None:
    backup.files()
    check_removal(backup.packages)
    # dpkg receives only the reviewed names. Never invoke purge or autoremove.
    _command("/usr/bin/dpkg", "--remove", *_names(backup.packages))
    check_removed_packages()
    if _command("/usr/bin/dpkg", "--audit").strip():
        raise ManagedInstallError("apt_package_set")


def restore_packages(backup: Archive) -> None:
    files = backup.files()
    _names(backup.packages)
    installed = read_apt_series("8.2").installed
    if not installed.items() <= dict(backup.packages).items():
        raise ManagedInstallError("apt_package_set")
    _command("/usr/bin/dpkg", "--force-confold", "--install", *files)
    if (read_apt_series("8.2").installed != dict(backup.packages)
            or _command("/usr/bin/dpkg", "--audit").strip()):
        raise ManagedInstallError("apt_package_set")
