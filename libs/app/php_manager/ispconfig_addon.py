"""Local opt-in deployment of the ISPConfig module. No panel core or account changes."""

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import subprocess

from libs.JBLibs.managed_fs import (
    ManagedFsError, ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file,
    restore_managed_path, snapshot_managed_path,
)

_SOURCE = Path(__file__).with_name("ispconfig")
_WEB = Path("/usr/local/ispconfig/interface/web")
_HOME = _WEB / "sysapps_php"
STATE = Path("/etc/jb_sys_apps/ispconfig-php")
_MODULES = (_HOME / "lib/remote.conf.php", _HOME / "lib/classes/remote.d/sysapps_php.inc.php")
_STAMP = STATE / "module.sha256"


@dataclass(frozen=True)
class AddonPlan:
    group: int
    original: tuple[ManagedPathSnapshot, ...]
    payload: tuple[bytes, ...]


def _files() -> tuple[bytes, ...]:
    code = tuple((_SOURCE / target.name).read_bytes() for target in _MODULES)
    return (*code, hashlib.sha256(b"".join(code)).hexdigest().encode("ascii"))


def extension_installed() -> bool:
    try:
        return all(snapshot_managed_path(path).data == data for path, data in zip((*_MODULES, _STAMP), _files()))
    except (OSError, ManagedFsError):
        return False


def review_extension() -> AddonPlan:
    """Allow a new module, a verified refresh or recovery after a panel upgrade."""
    import grp

    if os.geteuid() or not (_WEB / "admin/form/server_php.tform.php").is_file():
        raise ValueError("api_target_unverified")
    gid = grp.getgrnam("ispconfig").gr_gid
    originals = tuple(snapshot_managed_path(path) if path.parent.is_dir() else ManagedPathSnapshot(path, "missing")
                      for path in (*_MODULES, _STAMP))
    stamp = originals[-1]
    incoming = _files()
    for path in _MODULES:
        check = subprocess.run(["/usr/bin/php", "-n", "-l", str(_SOURCE / path.name)],
                               capture_output=True, timeout=10, check=False)
        if check.returncode:
            raise ValueError("api_extension_invalid")
    if any(entry.kind not in ("missing", "file") or entry.uid not in (0, None) for entry in originals):
        raise ValueError("api_conflict")
    prior = hashlib.sha256(b"".join(item.data for item in originals[:-1])).hexdigest().encode("ascii")
    if any(item.kind == "file" for item in originals[:-1]) and (
        stamp.kind != "file" or (stamp.data != prior and any(
            item.kind == "file" and item.data != incoming[i] for i, item in enumerate(originals[:-1])
        ))
    ):
        raise ValueError("api_conflict")
    return AddonPlan(gid, originals, incoming)


def install_extension(plan: AddonPlan) -> None:
    if review_extension() != plan:
        raise ValueError("api_conflict")
    for folder in (STATE, _HOME, _HOME / "lib", _HOME / "lib/classes", _MODULES[1].parent):
        if os.path.lexists(folder):
            snap = snapshot_managed_path(folder)
            if snap.kind != "directory" or snap.uid != 0 or snap.gid != plan.group or snap.mode != 0o750:
                raise ValueError("api_conflict")
        else:
            ensure_managed_directory(folder, mode=0o750, uid=0, gid=plan.group)
    touched: list[ManagedPathSnapshot] = []
    try:
        for original, payload in zip(plan.original, plan.payload):
            if snapshot_managed_path(original.path) != original:
                raise ValueError("api_conflict")
            touched.append(original)
            ensure_managed_file(original.path, payload, mode=0o640, uid=0, gid=plan.group)
        if not extension_installed():
            raise ValueError("api_extension_invalid")
    except (Exception, KeyboardInterrupt):
        for before in reversed(touched):
            restore_managed_path(before)
        raise
