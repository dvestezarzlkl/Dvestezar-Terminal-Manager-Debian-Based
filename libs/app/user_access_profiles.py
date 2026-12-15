"""Root-managed local access restriction intent (not the Hub profile cache).

Only SMB-only intent needs persistence. For unrestricted accounts the displayed
UNIX/UNIX+SMB distinction is derived from the observed local passdb inventory.
Missing or malformed restriction metadata is never an instruction to unlock.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re

from libs.JBLibs.managed_fs import (
    ManagedFsError, ensure_managed_file, snapshot_managed_path,
)

PROFILE_PATH = Path("/etc/jb_sys_apps/local_user_access_profiles.json")
SMB_ONLY = "SMB ONLY"
MAX_BYTES = 1024 * 1024
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}")
_STATES = frozenset({"pending", "active", "releasing"})


class LocalProfileError(RuntimeError):
    """Invalid or changed local access-profile state."""


@dataclass(frozen=True)
class LocalAccessProfile:
    username: str
    uid: int
    state: str
    previous_shell: str = "/bin/bash"


def valid_username(username: str) -> bool:
    return isinstance(username, str) and bool(_NAME.fullmatch(username)) and username.lower() not in ("root", "sftp_samba_user")


def _machine_id() -> str:
    from libs.app import cfg
    value = str(getattr(getattr(cfg, "machineInfo", None), "machine_id", "") or "").strip()
    if not value:
        try:
            value = Path("/etc/machine-id").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            raise LocalProfileError("Cannot verify machine identity.") from None
    if not re.fullmatch(r"[a-fA-F0-9]{32}", value):
        raise LocalProfileError("Cannot verify machine identity.")
    return value.lower()


def _validate_record(name: str, raw: dict) -> LocalAccessProfile:
    if (
        not valid_username(name) or not isinstance(raw, dict)
        or set(raw) != {"uid", "state", "previous_shell"}
        or type(raw["uid"]) is not int or raw["uid"] <= 0
        or raw["state"] not in _STATES
        or not isinstance(raw["previous_shell"], str)
        or not raw["previous_shell"].startswith("/")
        or len(raw["previous_shell"]) > 256
        or any(c in raw["previous_shell"] for c in "\x00\r\n:")
    ):
        raise LocalProfileError("Invalid local access-profile record.")
    return LocalAccessProfile(name, raw["uid"], raw["state"], raw["previous_shell"])


def load_profiles(*, path: Path = PROFILE_PATH, machine_id: str | None = None,
                  owner_uid: int = 0) -> dict[str, LocalAccessProfile]:
    try:
        parent = snapshot_managed_path(path.parent)
        if parent.kind == "missing":
            return {}
        if parent.kind != "directory" or parent.uid != owner_uid or parent.mode & 0o022:
            raise LocalProfileError("Unsafe local profile directory.")
        snap = snapshot_managed_path(path, max_file_bytes=MAX_BYTES)
        if snap.kind == "missing":
            return {}
        if snap.kind != "file" or snap.uid != owner_uid or snap.mode != 0o600:
            raise LocalProfileError("Unsafe local profile file.")
        raw = json.loads(snap.data.decode("utf-8"))
        if (
            not isinstance(raw, dict) or set(raw) != {"version", "machine_id", "users"}
            or raw["version"] != 1
            or raw["machine_id"] != (machine_id or _machine_id())
            or not isinstance(raw["users"], dict)
        ):
            raise LocalProfileError("Invalid or foreign-machine access profile file.")
        return {name: _validate_record(name, value) for name, value in raw["users"].items()}
    except (OSError, ValueError, UnicodeError, ManagedFsError, TypeError):
        raise LocalProfileError("Cannot read local access profiles.") from None


def profile_record(username: str) -> LocalAccessProfile | None:
    return load_profiles().get(username)


def terminal_restricted(username: str) -> bool:
    # Preserve the separate root recovery workflow even if this local
    # ordinary-user registry becomes unreadable.
    if username == "root":
        return False
    try:
        return profile_record(username) is not None
    except LocalProfileError:
        return True


def save_profile(username: str, record: LocalAccessProfile | None, *,
                 expected: LocalAccessProfile | None, path: Path = PROFILE_PATH,
                 machine_id: str | None = None, owner_uid: int = 0) -> None:
    if not valid_username(username):
        raise LocalProfileError("Invalid local profile username.")
    mid = machine_id or _machine_id()
    current = load_profiles(path=path, machine_id=mid, owner_uid=owner_uid)
    if current.get(username) != expected:
        raise LocalProfileError("Access profile changed; reopen the menu.")
    if record is None:
        current.pop(username, None)
    else:
        if record.username != username:
            raise LocalProfileError("Access profile identity mismatch.")
        current[username] = record
    users = {
        name: {"uid": item.uid, "state": item.state, "previous_shell": item.previous_shell}
        for name, item in current.items()
    }
    for name, value in users.items():
        _validate_record(name, value)
    data = (json.dumps({"version": 1, "machine_id": mid, "users": users},
                       sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(data) > MAX_BYTES:
        raise LocalProfileError("Local access profile file is too large.")
    try:
        ensure_managed_file(path, data, mode=0o600, uid=owner_uid, max_file_bytes=MAX_BYTES)
    except (OSError, ManagedFsError):
        raise LocalProfileError("Cannot persist local access profile.") from None
    if load_profiles(path=path, machine_id=mid, owner_uid=owner_uid) != current:
        raise LocalProfileError("Local access profile read-back failed.")
