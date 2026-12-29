"""Reconcile only SysApps-owned CLI sections. No ISPConfig writes or live jail changes."""

from configparser import ConfigParser, Error as IniError
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import stat

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file,
    restore_managed_path, snapshot_managed_path,
)

from .managed_install import ManagedInstallError, managed_slot_lock
from .managed_inventory import ManagedPhp, _protected, read_managed_builds
from .managed_modules import active_module_files


JAILKIT = Path("/etc/jailkit/jk_init.ini")
_LIMIT = 256 * 1024


@dataclass(frozen=True)
class JailkitEntry:
    build: ManagedPhp
    section: str
    changed: bool
    with_ini: bool


@dataclass(frozen=True)
class JailkitPlan:
    before: ManagedPathSnapshot
    payload: bytes
    entries: tuple[JailkitEntry, ...]

    @property
    def backup(self) -> Path:
        return self.entries[0].build.receipt.parent / "jailkit-backups" / f"{self.before.sha256}.ini"


def section_name(series: str) -> str:
    return "phpsys_php" + series.replace(".", "")


def _definition(build: ManagedPhp, name: str) -> tuple[str, bool]:
    """Never include entire directories, FPM pools, private settings or old module generations."""
    ini = build.prefix / "etc/php.ini"
    paths = [build.prefix / "bin/php"]
    with_ini = bool(ini.stat().st_mode & stat.S_IROTH and ini.parent.stat().st_mode & stat.S_IXOTH)
    if with_ini:
        paths.append(ini)
        if build.opcache_module:
            paths.append(build.prefix / build.opcache_module)
        directory, files, _ = active_module_files(ini.parent, ini)
        paths.extend(ini.parent / directory / f"{module}.so" for module in sorted(files))

    # read_managed_builds has verified the current link and every front door. jk_init
    # follows symlinks differently in force mode: create links BEFORE copying real files.
    physical = []
    links = []
    for path in paths:
        real = path.resolve(strict=True)
        if real != path:
            if real != build.current.readlink() / path.relative_to(build.prefix):
                raise ManagedInstallError("jailkit_conflict", name)
            links.append(str(path.parent))
        required = 0o005 if path == paths[0] else 0o004
        if (not _protected(real, stat.S_IFREG) or (real.stat().st_mode & required) != required
                or any(not parent.stat().st_mode & stat.S_IXOTH for parent in real.parents)):
            raise ManagedInstallError("jailkit_conflict", name)
        physical.append(str(real))
    body = f"[{name}]\ncomment = SysApps PHP {build.version} CLI\n"
    if links:
        body = (f"[{name}_links]\ncomment = SysApps PHP {build.series} CLI links\n"
                f"emptydirs = {', '.join(links)}\n{body}includesections = {name}_links\n")
    body += "emptydirs = /tmp\ndevices = /dev/null, /dev/urandom\npaths = " + ", ".join(physical) + "\n"
    digest = hashlib.sha256(body.encode()).hexdigest()
    return f"# BEGIN SysApps PHP {name} {digest}\n{body}# END SysApps PHP {name}\n", with_ini


def _parse(text: str) -> ConfigParser:
    parser = ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except IniError as error:
        raise ManagedInstallError("jailkit_conflict", JAILKIT.name) from error
    return parser


def _replace(text: str, name: str, desired: str) -> str:
    begin, end = f"# BEGIN SysApps PHP {name} ", f"# END SysApps PHP {name}\n"
    conflict = ManagedInstallError("jailkit_conflict", name)
    match = re.search(rf"(?ms)^{re.escape(begin)}([a-f0-9]{{64}})\n(.*?)^{re.escape(end)}", text)
    if text.count(begin) != int(bool(match)) or text.count(end) != int(bool(match)):
        raise conflict
    if match:
        if hashlib.sha256(match[2].encode()).hexdigest() != match[1] or f"[{name}]\n" not in match[2]:
            raise conflict
        if set(_parse(match[2]).sections()) - {name, name + "_links"}:
            raise conflict
        left, right = text[:match.start()], text[match.end():]
        # An extra setting following our end marker would be reassigned to the previous section.
        following = (line.strip() for line in right.splitlines()
                     if line.strip() and not line.lstrip().startswith(("#", ";")))
        if not next(following, "[").startswith("["):
            raise conflict
    elif not desired:
        return text
    else:
        # A foreign last line without a terminator must survive a full add/remove
        # cycle byte-for-byte. In that case put complete blocks before the original.
        left, right = (text, "") if text.endswith("\n") else ("", text)
    if any(section.lower() in (name, name + "_links") for section in _parse(left + right).sections()):
        raise conflict
    return left + desired + right


def _plan(builds: tuple[ManagedPhp, ...], *, remove: bool = False) -> JailkitPlan:
    if not builds:
        raise ManagedInstallError("receipt_check")
    if not _protected(JAILKIT, stat.S_IFREG) or JAILKIT.stat().st_nlink != 1:
        raise ManagedInstallError("jailkit_conflict", JAILKIT.name)
    before = snapshot_managed_path(JAILKIT, max_file_bytes=_LIMIT)
    text = before.data.decode("utf-8")
    _parse(text)
    entries = []
    for build in builds:
        name = section_name(build.series)
        desired, with_ini = ("", False) if remove else _definition(build, name)
        updated = _replace(text, name, desired)
        entries.append(JailkitEntry(build, name, updated != text, with_ini))
        text = updated
    _parse(text)
    if len(text.encode()) > _LIMIT:
        raise ManagedInstallError("jailkit_conflict", JAILKIT.name)
    return JailkitPlan(before, text.encode(), tuple(entries))


def review_jailkit() -> JailkitPlan | None:
    """Preview all verified installations, including those installed before automatic management."""
    return _plan(read_managed_builds()) if os.path.lexists(JAILKIT) else None


def _commit(plan: JailkitPlan) -> None:
    original = plan.before
    if original.data == plan.payload:
        return
    ensure_managed_directory(plan.backup.parent, mode=0o700, uid=0, gid=0)
    saved = snapshot_managed_path(plan.backup)
    if saved.kind == "missing":
        ensure_managed_file(plan.backup, original.data, mode=0o600, uid=0, gid=0)
    saved = snapshot_managed_path(plan.backup)
    if saved.data != original.data or saved.kind != "file" or saved.uid != 0 or saved.mode != 0o600:
        raise ManagedInstallError("jailkit_conflict", plan.backup.name)
    if snapshot_managed_path(JAILKIT) != original:
        raise ManagedInstallError("plan_changed")
    try:
        ensure_managed_file(JAILKIT, plan.payload, mode=original.mode, uid=original.uid, gid=original.gid)
        after = snapshot_managed_path(JAILKIT)
        if (after.data, after.uid, after.gid, after.mode) != (plan.payload, original.uid, original.gid, original.mode):
            raise ManagedInstallError("jailkit_conflict", JAILKIT.name)
        _parse(after.data.decode("utf-8"))
    except (Exception, KeyboardInterrupt):
        try:
            current = snapshot_managed_path(JAILKIT)
            if current.data == plan.payload:
                restore_managed_path(original)
            if snapshot_managed_path(JAILKIT) != original:
                raise ManagedInstallError("rollback_incomplete")
        except (ManagedFsError, OSError) as error:
            raise ManagedInstallError("rollback_incomplete") from error
        raise


def apply_jailkit(reviewed: JailkitPlan) -> None:
    """Revalidate all receipts, selection and the exact INI snapshot under the shared slot lock."""
    with managed_slot_lock(reviewed.entries[0].build):
        if review_jailkit() != reviewed:
            raise ManagedInstallError("plan_changed")
        _commit(reviewed)


def sync_slot(build: ManagedPhp, *, remove: bool = False) -> None:
    """Last step of a verified install, switch or removal, already under managed_slot_lock."""
    if os.path.lexists(JAILKIT):
        _commit(_plan((build,), remove=remove))
