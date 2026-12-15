"""Explicit SMB-only access lifecycle; preserve normal Unix filesystem identity.

This module owns only orchestration. JBLibs owns Unix accounts, Samba passdb,
and placement/validation/rollback of managed SSHD configuration.
"""
from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import pwd

import psutil
from libs.JBLibs import samba_passdb as samba, sshd_config as sshd
from libs.JBLibs.session_ack import current_authenticated_user
from libs.JBLibs.ssh_security import effective_sudo, password_state
from libs.JBLibs.systemUserManager import (
    SystemUserGroupError, SystemUserLifecycleError,
    create_locked_system_user, get_user_groups, sshMng,
)
from libs.app.runtime_lock import runtime_operation
from libs.app.user_access_profiles import (
    LocalAccessProfile, LocalProfileError, SMB_ONLY,
    profile_record, save_profile, valid_username,
)
from .user_access_policy import UserAccessPolicyError, _reload_sshd, _run

PRIVILEGED_GROUPS = frozenset({
    "root", "sudo", "wheel", "admin", "docker", "lxd", "disk", "shadow",
    "libvirt", "dialout",
})
_PROBES = ("127.0.0.1", "::1", "192.0.2.1", "2001:db8::1")


def nologin_shell() -> str:
    for value in ("/usr/sbin/nologin", "/sbin/nologin"):
        if os.path.isfile(value) and os.access(value, os.X_OK):
            return value
    raise LocalProfileError("No supported nologin shell is available.")


def _policy(username: str) -> tuple[str, str, str]:
    if not valid_username(username):
        raise LocalProfileError("Invalid SMB-only account name.")
    return (
        "smb-only:" + username,
        "00-jb-sys-apps-smb-only-" + username + ".conf",
        f"Match User {username}\n    DenyUsers {username}\nMatch all\n",
    )


def _deny_users(username: str, address: str, *, paths=sshd.SshdConfigPaths(),
                runner=_run) -> set[str]:
    # sshd -T can emit one line per member of a multivalued directive.
    # Preserve all DenyUsers entries from the shared parser invocation.
    values = set()
    def capture(args, **kwargs):
        result = runner(args, **kwargs)
        for line in (result.stdout or "").splitlines():
            key, _, value = line.partition(" ")
            if key.lower() == "denyusers":
                values.update(value.split())
        return result
    sshd.effective_sshd_values(username, address, paths=paths, runner=capture)
    return values


def ssh_denied(username: str, *, paths=sshd.SshdConfigPaths(), runner=_run) -> bool:
    ident, filename, content = _policy(username)
    if not sshd.managed_config_matches(ident, filename, content, paths=paths, runner=runner):
        return False
    return all(username in _deny_users(username, addr, paths=paths, runner=runner) for addr in _PROBES)


def _set_ssh_deny(username: str, enabled: bool, *, paths=sshd.SshdConfigPaths(),
                  runner=_run, reload_fn=_reload_sshd) -> None:
    ident, filename, content = _policy(username)
    candidate = content if enabled else None
    if sshd.managed_config_matches(ident, filename, candidate, paths=paths, runner=runner):
        if not enabled or ssh_denied(username, paths=paths, runner=runner):
            # Also reload on explicit repair: a prior interrupted Apply could
            # have persisted a valid file without reloading the daemon.
            reload_fn(runner=runner)
            return
    root_before = sshd.effective_sshd_values("root", "127.0.0.1", paths=paths, runner=runner)
    mutation = None
    try:
        if enabled:
            mutation = sshd.apply_managed_config(ident, filename, content, paths=paths, runner=runner)
            if not ssh_denied(username, paths=paths, runner=runner):
                raise LocalProfileError("Effective SSH denial could not be verified.")
        else:
            mutation = sshd.remove_managed_config(ident, filename, paths=paths, runner=runner)
            if not sshd.managed_config_matches(ident, filename, None, paths=paths, runner=runner):
                raise LocalProfileError("Owned SSH denial was not removed.")
        if sshd.effective_sshd_values("root", "127.0.0.1", paths=paths, runner=runner) != root_before:
            raise LocalProfileError("Root SSH policy changed unexpectedly.")
        reload_fn(runner=runner)
    except Exception as exc:
        if mutation is not None:
            try:
                sshd.restore_mutation(mutation)
                sshd.validate_sshd_config(paths=paths, runner=runner)
                reload_fn(runner=runner)
            except Exception:
                raise LocalProfileError("SSH profile change and rollback require administrator review.") from None
        raise LocalProfileError("SSH profile change failed: " + type(exc).__name__) from None


def _entry(username: str):
    # Reuse the passdb local-files/NSS identity check, including protected UIDs.
    try:
        uid = samba._local_uid(username)
        entry = pwd.getpwnam(username)
        if entry.pw_uid != uid:
            raise LocalProfileError("Local Unix identity changed.")
        return entry
    except (samba.SambaPassdbError, KeyError, OSError):
        raise LocalProfileError("Cannot verify ordinary local Unix identity.") from None


def _ordinary(username: str):
    from .menu_user_samba import _ownership_reason
    reason = _ownership_reason(username)
    if reason:
        raise LocalProfileError(reason)
    entry = _entry(username)
    if current_authenticated_user() == username or os.environ.get("SUDO_USER") == username:
        raise LocalProfileError("Cannot change the current administrative login profile.")
    sudo_state = effective_sudo(username)
    if sudo_state is True:
        raise LocalProfileError("User has effective sudo privileges; remove the actual sudoers rule first.")
    if sudo_state is None:
        raise LocalProfileError("Cannot verify effective sudo (policy query failed); inspect sudo -n -l -U for this account.")
    try:
        if PRIVILEGED_GROUPS.intersection(get_user_groups(username)):
            raise LocalProfileError("Remove privileged group memberships first.")
    except SystemUserGroupError as exc:
        raise LocalProfileError("Cannot verify Unix group membership.") from exc
    return entry


def _require_idle(uid: int) -> None:
    # Do not silently kill active SSH sessions or an in-progress SMB backup.
    try:
        for proc in psutil.process_iter(["uids"]):
            ids = proc.info.get("uids")
            if ids is None:
                raise LocalProfileError("Cannot verify active user processes.")
            if uid in (ids.real, ids.effective, ids.saved):
                raise LocalProfileError("User has active processes; disconnect before changing profile.")
    except (psutil.Error, OSError):
        raise LocalProfileError("Cannot verify active user processes.") from None


def health(username: str, record: LocalAccessProfile | None = None) -> tuple[str, ...]:
    """Read-only effective restriction check; a pending record remains restricted."""
    try:
        record = record or profile_record(username)
        if record is None:
            return ("No declared SMB-only profile.",)
        entry = _entry(username)
        if entry.pw_uid != record.uid:
            return ("Local account UID differs from the stored profile.",)
        errors = []
        if record.state != "active":
            errors.append("Profile transition incomplete.")
        if entry.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin"):
            errors.append("Login shell is not nologin.")
        if password_state(username).locked is not True:
            errors.append("Unix password is not verified locked.")
        if effective_sudo(username) is not False:
            errors.append("Effective sudo is present or unknown.")
        if PRIVILEGED_GROUPS.intersection(get_user_groups(username)):
            errors.append("Privileged group membership.")
        if not ssh_denied(username):
            errors.append("Effective SSH deny is missing or changed.")
        return tuple(errors)
    except (LocalProfileError, SystemUserGroupError, sshd.SshdConfigError, UserAccessPolicyError, OSError):
        return ("Cannot verify effective SMB-only restrictions.",)


def enable_smb_only(username: str, *, allow_absent: bool = False) -> LocalAccessProfile:
    """Persist restrictive intent before mutation; partial failure stays restricted."""
    with runtime_operation("ssh.smb-profile"):
        entry = _ordinary(username)
        current = profile_record(username)
        if current is not None and current.uid != entry.pw_uid:
            raise LocalProfileError("Stored profile belongs to a different Unix identity.")
        state = samba.inspect_account(username)
        permitted = (samba.PRESENT, samba.DISABLED, samba.ABSENT) if allow_absent else (samba.PRESENT, samba.DISABLED)
        if state.state not in permitted or (state.uid is not None and state.uid != entry.pw_uid):
            raise LocalProfileError("A supported matching local Samba identity is required.")
        _require_idle(entry.pw_uid)
        shell = nologin_shell()
        prior = current.previous_shell if current else (
            entry.pw_shell if entry.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin") and os.path.isfile(entry.pw_shell) else "/bin/bash"
        )
        pending = LocalAccessProfile(username, entry.pw_uid, "pending", prior)
        save_profile(username, pending, expected=current)
        try:
            if _entry(username).pw_uid != pending.uid:
                raise LocalProfileError("Local Unix identity changed.")
            if sshMng.setUserShell(username, shell):
                raise LocalProfileError("Cannot set nologin shell.")
            if password_state(username).locked is not True and sshMng.lockSystemUserPwd(username):
                raise LocalProfileError("Cannot lock Unix password.")
            _set_ssh_deny(username, True)
            active = replace(pending, state="active")
            errors = health(username, active)
            if errors:
                raise LocalProfileError(" ".join(errors))
            save_profile(username, active, expected=pending)
            return active
        except (LocalProfileError, OSError, SystemUserGroupError, sshd.SshdConfigError, UserAccessPolicyError) as exc:
            raise LocalProfileError("SMB-only profile incomplete; repair required. " + str(exc)) from None


def release_smb_only(username: str) -> None:
    """Explicitly permit ordinary account management; do not unlock Unix password."""
    with runtime_operation("ssh.smb-profile"):
        entry = _ordinary(username)
        current = profile_record(username)
        if current is None or current.uid != entry.pw_uid:
            raise LocalProfileError("No matching stored SMB-only profile.")
        _require_idle(entry.pw_uid)
        if password_state(username).locked is not True:
            raise LocalProfileError("Repair the Unix password lock before releasing this profile.")
        if not ssh_denied(username):
            raise LocalProfileError("Repair the SSH denial before releasing this profile.")
        pending = replace(current, state="releasing")
        save_profile(username, pending, expected=current)
        shell = current.previous_shell if os.path.isfile(current.previous_shell) else "/bin/bash"
        if shell in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
            shell = "/bin/bash"
        try:
            if sshMng.setUserShell(username, shell):
                raise LocalProfileError("Cannot restore ordinary login shell.")
            if _entry(username).pw_shell != shell or password_state(username).locked is not True:
                raise LocalProfileError("Cannot verify shell/password lock.")
            _set_ssh_deny(username, False)
            save_profile(username, None, expected=pending)
        except Exception:
            # This was an explicit release request, but a failed transition
            # must not silently claim success or deliberately leave SSH open.
            try:
                sshMng.setUserShell(username, nologin_shell())
                _set_ssh_deny(username, True)
            except Exception:
                pass
            raise LocalProfileError("Profile release incomplete; verify/repair restrictions.") from None


def create_smb_only(username: str, password: str) -> None:
    from .menu_user_samba import _ownership_reason
    if not valid_username(username) or _ownership_reason(username, creating=True):
        raise LocalProfileError("Cannot create protected or managed account.")
    if profile_record(username) is not None:
        raise LocalProfileError("A stale local profile exists; resolve it first.")
    state = samba.inspect_account(username)
    if state.state != samba.ABSENT:
        raise LocalProfileError("A supported absent Samba identity is required.")
    with runtime_operation("ssh.smb-profile"):
        try:
            create_locked_system_user(username, home="/home/" + username, shell=nologin_shell())
        except SystemUserLifecycleError as exc:
            raise LocalProfileError(str(exc)) from None
        try:
            record = enable_smb_only(username, allow_absent=True)
            samba.create_account(username, password, expected_uid=record.uid, expected=state)
        except (LocalProfileError, samba.SambaPassdbError, SystemUserGroupError) as exc:
            raise LocalProfileError("Unix identity created; SMB-only creation incomplete. " + str(exc)) from None


def cleanup_deleted_profile(username: str, expected_uid: int) -> None:
    """Remove only our metadata and SSH denial after verified Unix deletion."""
    record = profile_record(username)
    if record is None:
        return
    if record.uid != expected_uid:
        raise LocalProfileError("Stale profile identity; cleanup requires review.")
    try:
        pwd.getpwnam(username)
    except KeyError:
        pass
    else:
        raise LocalProfileError("Unix identity still exists.")
    _set_ssh_deny(username, False)
    save_profile(username, None, expected=record)


def profile_table_label(username, uid, records, backend, samba_uids) -> str:
    if username == "root":
        return "UNIX"
    if records is None:
        return "PROFILE ?"
    record = records.get(username)
    if record is not None:
        if record.uid != uid or record.state != "active" or samba_uids.get(username) != uid or health(username, record):
            return "SMB ONLY !"
        return SMB_ONLY
    if backend.state == samba.UNAVAILABLE:
        return "UNIX"
    if backend.state != samba.AVAILABLE or uid is None:
        return "UNIX ?"
    if username in samba_uids:
        return "UNIX+SMB" if samba_uids[username] == uid else "UNIX ?"
    return "UNIX"
