"""Local apply/revoke orchestration for temporary break-glass accounts.

This module composes existing account, authorized_keys, sudo and SSH-policy
backends. It owns no alternative useradd/sshd writer.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Callable
import pwd

from libs.JBLibs.helper import userExists
from libs.JBLibs.ssh_authorized_keys import (
    ensure_authorized_keys,
    restore_authorized_keys,
    snapshot_authorized_keys,
)
from libs.JBLibs.ssh_security import authorized_key_count, password_state
from libs.JBLibs.systemUserManager import (
    create_locked_system_user,
    ensure_user_group,
    expire_system_user,
    remove_system_user,
    terminate_system_user_sessions,
    sshMng,
)
from libs.app.break_glass import (
    BreakGlassGrant,
    ensure_apply_window,
    validate_grant,
)
from libs.app.break_glass_lock import break_glass_lock
from libs.app.break_glass_scheduler import ensure_expiry_timer
from libs.app.break_glass_store import (
    STATUS_ACTIVE,
    STATUS_APPLYING,
    STATUS_PENDING,
    LocalBreakGlassRecord,
    begin_apply,
    get_record,
    mark_active,
    mark_apply_rolled_back,
    mark_live_error,
    mark_revoked,
)
from libs.app.menus.app_30_ssh.user_access_policy import (
    AccessAxisPolicy,
    MODE_CIDR,
    MODE_OFF,
    UserAccessPolicy,
    apply_policy,
    live_status,
    remove_policy_artifacts,
    save_policy,
)


HOME_ROOT = Path("/home")
SHELL = "/bin/bash"
COMMENT_PREFIX = "SysApps break-glass "


class BreakGlassLocalError(RuntimeError):
    pass


class BreakGlassRevokeError(BreakGlassLocalError):
    def __init__(self, failures: tuple[str, ...]):
        self.failures = failures
        super().__init__(
            "Break-glass revoke incomplete: " + ",".join(failures)
        )


@dataclass(frozen=True)
class BreakGlassLocalApplyResult:
    status: str
    grant_id: str
    username: str


def _require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("Break-glass account lifecycle requires root.")


def _home(grant: BreakGlassGrant) -> str:
    item = validate_grant(grant)
    return str(HOME_ROOT / item.username)


def _comment(grant: BreakGlassGrant) -> str:
    item = validate_grant(grant)
    return COMMENT_PREFIX + item.grant_id


def _policy(grant: BreakGlassGrant) -> UserAccessPolicy:
    item = validate_grant(grant)
    return UserAccessPolicy(
        password=AccessAxisPolicy(MODE_OFF),
        public_key=AccessAxisPolicy(
            MODE_CIDR,
            (),
            item.source_cidrs,
        ),
        password_totp=False,
    )


def _owned_account_state(grant: BreakGlassGrant) -> str:
    """Return missing/owned; refuse to adopt a pre-existing colliding account."""
    item = validate_grant(grant)
    try:
        entry = pwd.getpwnam(item.username)
    except KeyError:
        return "missing"
    if (
        entry.pw_uid == 0
        or entry.pw_dir != _home(item)
        or entry.pw_shell != SHELL
        or entry.pw_gecos != _comment(item)
    ):
        raise BreakGlassLocalError(
            "Existing break-glass username is not owned by this grant."
        )
    return "owned"


def _clear_authorized_keys(username: str) -> None:
    if not userExists(username, checkWhiteSpace=False):
        return
    snapshot = snapshot_authorized_keys(username)
    if not snapshot.existed:
        return
    empty = replace(
        snapshot,
        existed=False,
        data=b"",
    )
    restore_authorized_keys(empty)
    if authorized_key_count(username) != 0:
        raise BreakGlassLocalError(
            "Break-glass authorized_keys did not clear."
        )


def _set_nopasswd(username: str, enabled: bool) -> None:
    error = sshMng.enforce_sudo_nopasswd(username, enabled)
    if error:
        raise BreakGlassLocalError(
            "Managed sudo NOPASSWD mutation failed."
        )
    if enabled and not sshMng.has_sudo_nopasswd(username):
        raise BreakGlassLocalError(
            "Managed sudo NOPASSWD is not effective."
        )
    if not enabled and sshMng.has_sudo_nopasswd(username):
        raise BreakGlassLocalError(
            "Managed sudo NOPASSWD did not clear."
        )


def _verify_active(grant: BreakGlassGrant) -> None:
    item = validate_grant(grant)
    if _owned_account_state(item) != "owned":
        raise BreakGlassLocalError("Break-glass account is missing.")
    pwd_state = password_state(item.username)
    if pwd_state.locked is not True:
        raise BreakGlassLocalError("Break-glass Unix password is not locked.")
    if authorized_key_count(item.username) != 1:
        raise BreakGlassLocalError(
            "Break-glass account must have exactly one authorized key."
        )
    if not sshMng.is_sudoer(item.username):
        raise BreakGlassLocalError("Break-glass account is not a sudoer.")
    if not sshMng.has_sudo_nopasswd(item.username):
        raise BreakGlassLocalError(
            "Break-glass managed sudo NOPASSWD is missing."
        )
    if live_status(item.username, _policy(item)) != "effective":
        raise BreakGlassLocalError(
            "Break-glass KEY ONLY/CIDR SSH policy is not effective."
        )


def revoke_record_artifacts(record: LocalBreakGlassRecord) -> None:
    """Fail-safe, idempotent revoke used by rollback and offline expiry.

    Account expiration is attempted first. Once the account is expired or gone,
    policy cleanup cannot re-open access even if later user deletion fails.
    """
    _require_root()
    if not isinstance(record, LocalBreakGlassRecord):
        raise TypeError("record must be LocalBreakGlassRecord")
    grant = validate_grant(record.grant)
    username = grant.username
    failures: list[str] = []

    exists = bool(userExists(username, checkWhiteSpace=False))
    hard_disabled = not exists
    account_gone = not exists

    if exists:
        try:
            expire_system_user(username)
            hard_disabled = True
        except Exception as exc:
            failures.append(type(exc).__name__)

        try:
            terminate_system_user_sessions(username)
        except Exception as exc:
            failures.append(type(exc).__name__)

        try:
            _clear_authorized_keys(username)
        except Exception as exc:
            failures.append(type(exc).__name__)

    try:
        _set_nopasswd(username, False)
    except Exception as exc:
        failures.append(type(exc).__name__)

    if exists:
        try:
            remove_system_user(
                username,
                expected_home=_home(grant),
                remove_home=True,
            )
            account_gone = not bool(
                userExists(username, checkWhiteSpace=False)
            )
            if not account_gone:
                failures.append("AccountStillExists")
        except Exception as exc:
            failures.append(type(exc).__name__)
    else:
        account_gone = True

    if hard_disabled or account_gone:
        try:
            remove_policy_artifacts(username)
        except Exception as exc:
            failures.append(type(exc).__name__)
    else:
        # Keep the restrictive CIDR policy when neither account-expiry nor
        # account deletion succeeded; removing it could widen key access.
        failures.append("PolicyCleanupDeferred")

    if failures:
        raise BreakGlassRevokeError(tuple(failures))


def _apply_staged_grant_locked(
    *,
    machine_id: str,
    grant_id: str,
    now: datetime,
    store_path: Path | None = None,
    clock: Callable[[], datetime] | None = None,
) -> BreakGlassLocalApplyResult:
    _require_root()
    record = get_record(
        machine_id=machine_id,
        grant_id=grant_id,
        path=store_path,
    )

    if record.status == STATUS_ACTIVE:
        try:
            active_now = (
                clock()
                if clock is not None
                else datetime.now(timezone.utc)
            )
            ensure_apply_window(record.grant, now=active_now)
            _verify_active(record.grant)
        except Exception as exc:
            mark_live_error(
                machine_id=machine_id,
                grant_id=grant_id,
                error_type=type(exc).__name__,
                path=store_path,
            )
            raise
        return BreakGlassLocalApplyResult(
            "NO_CHANGE",
            record.grant.grant_id,
            record.grant.username,
        )

    if record.status == STATUS_APPLYING:
        # Previous process may have crashed after any mutation. Never adopt the
        # account. Only revoke if it is absent or proves it was created by this
        # grant's atomic useradd comment/home/shell identity.
        try:
            ownership = _owned_account_state(record.grant)
            if ownership in {"missing", "owned"}:
                revoke_record_artifacts(record)
                mark_apply_rolled_back(
                    machine_id=machine_id,
                    grant_id=grant_id,
                    now=now,
                    error_type="RecoveredInterruptedApply",
                    path=store_path,
                )
        except Exception as exc:
            mark_live_error(
                machine_id=machine_id,
                grant_id=grant_id,
                error_type=type(exc).__name__,
                path=store_path,
            )
            raise BreakGlassLocalError(
                "Cannot recover interrupted break-glass Apply."
            ) from exc
        record = get_record(
            machine_id=machine_id,
            grant_id=grant_id,
            path=store_path,
        )

    if record.status != STATUS_PENDING:
        raise BreakGlassLocalError(
            f"Break-glass grant is not applicable from {record.status}."
        )

    applying = begin_apply(
        machine_id=machine_id,
        grant_id=grant_id,
        now=now,
        path=store_path,
    )
    grant = applying.grant
    mutation_started = False
    try:
        if _owned_account_state(grant) != "missing":
            raise BreakGlassLocalError(
                "Break-glass account already exists before Apply."
            )

        create_locked_system_user(
            grant.username,
            home=_home(grant),
            shell=SHELL,
            comment=_comment(grant),
        )
        mutation_started = True

        added = ensure_authorized_keys(
            grant.username,
            (grant.public_key,),
        )
        if len(added) != 1:
            raise BreakGlassLocalError(
                "New break-glass account did not receive exactly one new key."
            )

        ensure_user_group(grant.username, "sudo")
        _set_nopasswd(grant.username, True)

        policy = _policy(grant)
        save_policy(grant.username, policy)
        result = apply_policy(grant.username, policy)
        if result.status not in {"APPLIED", "NO_CHANGE"}:
            raise BreakGlassLocalError(
                "Break-glass SSH policy did not apply."
            )
        _verify_active(grant)

        final_now = (
            clock()
            if clock is not None
            else datetime.now(timezone.utc)
        )
        ensure_apply_window(grant, now=final_now)
        mark_active(
            machine_id=machine_id,
            grant_id=grant_id,
            applied_at=final_now,
            path=store_path,
        )
        return BreakGlassLocalApplyResult(
            "APPLIED",
            grant.grant_id,
            grant.username,
        )
    except Exception as exc:
        error_type = type(exc).__name__
        if mutation_started:
            try:
                revoke_record_artifacts(applying)
            except Exception as revoke_exc:
                mark_live_error(
                    machine_id=machine_id,
                    grant_id=grant_id,
                    error_type=type(revoke_exc).__name__,
                    path=store_path,
                )
                raise BreakGlassLocalError(
                    "Break-glass Apply failed and rollback is incomplete."
                ) from exc
        try:
            mark_apply_rolled_back(
                machine_id=machine_id,
                grant_id=grant_id,
                now=now,
                error_type=error_type,
                path=store_path,
            )
        except Exception:
            mark_live_error(
                machine_id=machine_id,
                grant_id=grant_id,
                error_type=error_type,
                path=store_path,
            )
        raise BreakGlassLocalError(
            f"Break-glass Apply failed: {error_type}"
        ) from exc


def apply_staged_grant(
    *,
    machine_id: str,
    grant_id: str,
    now: datetime,
    store_path: Path | None = None,
    clock: Callable[[], datetime] | None = None,
) -> BreakGlassLocalApplyResult:
    """Apply one staged grant only with offline cleanup already armed."""
    _require_root()
    ensure_expiry_timer()
    with break_glass_lock():
        return _apply_staged_grant_locked(
            machine_id=machine_id,
            grant_id=grant_id,
            now=now,
            store_path=store_path,
            clock=clock,
        )


def _revoke_local_grant_locked(
    *,
    machine_id: str,
    grant_id: str,
    now: datetime,
    store_path: Path | None = None,
) -> BreakGlassLocalApplyResult:
    """Revoke one local grant while the caller owns break_glass_lock()."""
    _require_root()
    record = get_record(
        machine_id=machine_id,
        grant_id=grant_id,
        path=store_path,
    )
    if record.status in {"revoked", "rejected_expired"}:
        return BreakGlassLocalApplyResult(
            "NO_CHANGE",
            record.grant.grant_id,
            record.grant.username,
        )
    if record.status == STATUS_PENDING:
        mark_revoked(
            machine_id=machine_id,
            grant_id=grant_id,
            completed_at=now,
            path=store_path,
        )
        return BreakGlassLocalApplyResult(
            "REVOKED",
            record.grant.grant_id,
            record.grant.username,
        )
    try:
        revoke_record_artifacts(record)
    except Exception as exc:
        mark_live_error(
            machine_id=machine_id,
            grant_id=grant_id,
            error_type=type(exc).__name__,
            path=store_path,
        )
        raise
    mark_revoked(
        machine_id=machine_id,
        grant_id=grant_id,
        completed_at=now,
        path=store_path,
    )
    return BreakGlassLocalApplyResult(
        "REVOKED",
        record.grant.grant_id,
        record.grant.username,
    )


def revoke_local_grant(
    *,
    machine_id: str,
    grant_id: str,
    now: datetime,
    store_path: Path | None = None,
) -> BreakGlassLocalApplyResult:
    """Revoke one local grant immediately; terminal states are idempotent."""
    _require_root()
    with break_glass_lock():
        return _revoke_local_grant_locked(
            machine_id=machine_id,
            grant_id=grant_id,
            now=now,
            store_path=store_path,
        )
