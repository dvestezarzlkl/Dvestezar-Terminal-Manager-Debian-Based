"""Verify an installed managed PHP build without executing its binaries."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat


_RECORDS = Path("/etc/jb_sys_apps/php-builds")
_PREFIX_ROOT = Path("/opt/phpsys")
_UNIT_PREFIX = "phpsys"
_VERSION = re.compile(r"[1-9][0-9]?\.[0-9]{1,2}\.[0-9]{1,3}")
_SHA = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class ManagedPhp:
    """The verified files and service identity of one current managed build."""

    version: str
    prefix: Path
    series: str
    unit: str
    socket: Path

    @property
    def receipt(self) -> Path:
        return _RECORDS / f"{self.series}.json"

    @property
    def unit_file(self) -> Path:
        return Path("/etc/systemd/system") / self.unit


def managed_php(version: str) -> ManagedPhp:
    """Layout shared by first install and inventory of existing managed builds."""
    if not _VERSION.fullmatch(version):
        raise ValueError("Invalid managed PHP version")
    series = version.rsplit(".", 1)[0]
    name = f"{_UNIT_PREFIX}-php{series.replace('.', '')}"
    return ManagedPhp(version, _PREFIX_ROOT / f"php-{version}", series,
                      f"{name}-fpm.service", Path("/run") / name / "www.sock")


def _protected(path: Path, mode: int) -> bool:
    if not path.is_absolute():
        return False
    for candidate in (path, *path.parents):
        state = candidate.lstat()
        if state.st_uid or state.st_mode & 0o022:
            return False
        expected = mode if candidate == path else stat.S_IFDIR
        if stat.S_IFMT(state.st_mode) != expected:
            return False
    return True


def _digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def read_managed_builds() -> tuple[ManagedPhp, ...]:
    """One external root-owned receipt per series, matching both actual binary hashes."""
    try:
        if os.name != "posix" or not _protected(_RECORDS, stat.S_IFDIR):
            return ()
    except OSError:
        return ()
    builds = []
    for receipt in sorted(_RECORDS.glob("*.json"))[:32]:
        try:
            if not _protected(receipt, stat.S_IFREG) or receipt.stat().st_size > 8192:
                continue
            data = json.loads(receipt.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("schema") != "phpsys-installed/v1":
                continue
            version = data.get("version")
            if not isinstance(version, str) or not _VERSION.fullmatch(version):
                continue
            build = managed_php(version)
            if receipt != build.receipt:
                continue
            prefix = build.prefix
            files = {
                "cli_sha256": prefix / "bin/php",
                "fpm_sha256": prefix / "sbin/php-fpm",
            }
            if not all(
                isinstance(data.get(key), str) and _SHA.fullmatch(data[key])
                and _protected(path, stat.S_IFREG) and path.stat().st_size <= 256 * 1024 * 1024
                and _digest(path) == data[key]
                for key, path in files.items()
            ):
                continue
            config = prefix / "etc/php.ini"
            pool = prefix / "etc/php-fpm.d/www.conf"
            if not all(_protected(path, stat.S_IFREG) for path in (
                config, prefix / "etc/php-fpm.conf", pool, build.unit_file,
            )):
                continue
            builds.append(build)
        except (OSError, ValueError):
            continue
    return tuple(builds)
