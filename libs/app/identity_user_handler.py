"""Desired-State capability handler for one existing Unix/SSH identity.

The handler deliberately does not create users or secrets. Password hashes and
TOTP secrets remain local. Public SSH keys are additive. SSH access policy is
applied through the existing guarded user_access_policy backend.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import grp
import json
import os
from pathlib import Path
import pwd
import stat
import tempfile
from typing import Any, Mapping

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)
from libs.JBLibs.ssh_authorized_keys import (
    AuthorizedKeysSnapshot,
    ensure_authorized_keys,
    restore_authorized_keys,
    snapshot_authorized_keys,
)
from libs.JBLibs.ssh_security import (
    effective_sudo,
    list_authorized_keys,
    parse_authorized_key_line,
    password_state,
    totp_state,
)
from libs.JBLibs.systemUserManager import (
    ensure_user_group,
    get_user_groups,
    remove_user_group,
    sshMng,
)

from libs.app.identity_user_template import (
    CAPABILITY,
    KEY_MODE_ENSURE,
    SECRET_KEEP_LOCAL,
)
from libs.app.menus.app_30_ssh.totp_manager import (
    PASSWORD_TOTP_GROUP,
    TOTP_GROUP,
    legacy_password_totp_required,
    password_user_enabled,
    user_enabled as key_totp_user_enabled,
)
from libs.app.menus.app_30_ssh.user_access_policy import (
    MODE_ANY,
    MODE_CIDR,
    MODE_INHERIT,
    MODE_OFF,
    AccessAxisPolicy,
    UserAccessPolicy,
    UserAccessPolicyError,
    UserAccessPolicyPaths,
    apply_policy,
    desired_path,
    legacy_desired_path,
    live_status as access_live_status,
    load_policy as load_access_policy,
    restore_live_backup,
    save_policy as save_access_policy,
)


_ALLOWED_AXIS_MODES = {MODE_OFF, MODE_ANY, MODE_CIDR}
_MAX_DESIRED_BYTES = 1024 * 1024


class IdentityUserHandlerError(RuntimeError):
    pass


@dataclass(frozen=True)
class _DesiredIdentity:
    username: str
    home: str
    primary_group: str
    shell: str
    groups: tuple[str, ...]
    sudo: bool
    sudo_nopasswd: bool
    dialout: bool
    password_has_hash: bool
    password_locked: bool | None
    totp_mode: str
    public_keys: tuple[str, ...]
    access: UserAccessPolicy


@dataclass(frozen=True)
class _PlanState:
    username: str
    home: str
    primary_group: str
    shell: str
    groups: tuple[str, ...]
    sudo_group: bool
    sudo_effective: bool | None
    sudo_nopasswd: bool
    password_has_hash: bool | None
    password_locked: bool | None
    key_fingerprints: tuple[str, ...]
    access: UserAccessPolicy
    access_status: str
    totp_secret_ready: bool
    password_totp_required: bool
    key_totp_enabled: bool


@dataclass(frozen=True)
class _FileSnapshot:
    path: Path
    existed: bool
    data: bytes = b""
    mode: int = 0o600


@dataclass(frozen=True)
class _IdentitySnapshot:
    state: _PlanState
    authorized_keys: AuthorizedKeysSnapshot
    desired_v3: _FileSnapshot
    desired_v1: _FileSnapshot


@dataclass
class _RuntimeMutation:
    access_backup: str = ""
    generic_groups_added: list[str] = field(default_factory=list)
    dialout_added: bool = False
    dialout_removed: bool = False
    sudo_added: bool = False
    sudo_removed: bool = False


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise IdentityUserHandlerError(f"{label} must be an object.")
    return value


def _reject_extra(
    item: Mapping[str, Any],
    allowed: set[str],
    label: str,
) -> None:
    extra = set(item) - allowed
    if extra:
        raise IdentityUserHandlerError(
            f"Unsupported {label} fields: " + ", ".join(sorted(extra))
        )


def _bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        raise IdentityUserHandlerError(f"{label} must be boolean.")
    return value


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IdentityUserHandlerError(f"{label} must be a non-empty string.")
    return value.strip()


def _axis_from_template(raw: Any, label: str) -> AccessAxisPolicy:
    item = _mapping(raw, label)
    _reject_extra(
        item,
        {"mode", "source_lists", "sources", "resolved_sources"},
        label,
    )
    for field_name in ("source_lists", "sources", "resolved_sources"):
        value = item.get(field_name, [])
        if not isinstance(value, list) or not all(
            isinstance(entry, str) for entry in value
        ):
            raise IdentityUserHandlerError(
                f"{label}.{field_name} must be a string array."
            )
    mode = _text(item.get("mode"), f"{label}.mode").lower()
    if mode == MODE_INHERIT or mode not in _ALLOWED_AXIS_MODES:
        raise IdentityUserHandlerError(
            f"{label} mode {mode!r} is not portable."
        )
    resolved = item.get("resolved_sources", [])
    if not isinstance(resolved, list) or not all(
        isinstance(value, str) for value in resolved
    ):
        raise IdentityUserHandlerError(
            f"{label}.resolved_sources must be a string array."
        )
    sources = tuple(value.strip() for value in resolved if value.strip())
    if mode == MODE_CIDR and not sources:
        raise IdentityUserHandlerError(
            f"{label} CIDR mode has no resolved source."
        )
    if mode != MODE_CIDR:
        sources = ()
    # Source-list names are source-host metadata. The portable import binds the
    # already-resolved networks explicitly so destination list contents cannot
    # silently change the exported security boundary.
    return AccessAxisPolicy(mode=mode, source_lists=(), sources=sources)


def _public_keys(
    raw: Any,
    resources: ResourceStore,
) -> tuple[str, ...]:
    item = _mapping(raw, "ssh.authorized_keys")
    _reject_extra(item, {"mode", "keys"}, "ssh.authorized_keys")
    if item.get("mode") != KEY_MODE_ENSURE:
        raise IdentityUserHandlerError(
            "Only additive authorized_keys mode is supported."
        )
    refs = item.get("keys", [])
    if not isinstance(refs, list):
        raise IdentityUserHandlerError(
            "ssh.authorized_keys.keys must be an array."
        )
    result: list[str] = []
    seen: set[str] = set()
    for ref_raw in refs:
        ref = _mapping(ref_raw, "authorized key reference")
        _reject_extra(
            ref,
            {"resource", "fingerprint"},
            "authorized key reference",
        )
        name = _text(ref.get("resource"), "authorized key resource")
        resource = resources.get(name)
        if resource.encoding.value == "reference":
            raise IdentityUserHandlerError(
                "SSH public keys must be inline text/base64 resources."
            )
        try:
            line = resource.as_bytes().decode("utf-8").strip()
        except UnicodeDecodeError as exc:
            raise IdentityUserHandlerError(
                f"SSH public-key resource {name!r} is not UTF-8."
            ) from exc
        parsed = parse_authorized_key_line(line)
        if parsed is None or not parsed.valid:
            raise IdentityUserHandlerError(
                f"SSH public-key resource {name!r} is invalid."
            )
        expected = str(ref.get("fingerprint") or "").strip()
        if expected and expected != parsed.fingerprint:
            raise IdentityUserHandlerError(
                f"SSH public-key fingerprint mismatch for resource {name!r}."
            )
        if parsed.line not in seen:
            seen.add(parsed.line)
            result.append(parsed.line)
    return tuple(result)


def _desired_identity(
    operation: Operation,
    resources: ResourceStore,
) -> _DesiredIdentity:
    if operation.capability != CAPABILITY or operation.action != "ensure":
        raise IdentityUserHandlerError("Unsupported identity.user operation.")
    username = _text(operation.subject, "identity username")
    if username == "root":
        raise IdentityUserHandlerError(
            "Root is not managed by identity.user templates."
        )
    try:
        pwd.getpwnam(username)
    except KeyError as exc:
        raise IdentityUserHandlerError(
            f"Destination system user does not exist: {username}"
        ) from exc

    params = _mapping(operation.params, "identity params")
    allowed = {"account", "privilege", "password", "totp", "ssh"}
    extra = set(params) - allowed
    if extra:
        raise IdentityUserHandlerError(
            "Unsupported identity fields: " + ", ".join(sorted(extra))
        )

    account = _mapping(params.get("account"), "account")
    _reject_extra(
        account,
        {"home", "shell", "primary_group", "groups"},
        "account",
    )
    home = _text(account.get("home"), "account.home")
    primary_group = _text(
        account.get("primary_group"),
        "account.primary_group",
    )
    shell = _text(account.get("shell"), "account.shell")
    if not os.path.isabs(home) or not os.path.isabs(shell):
        raise IdentityUserHandlerError(
            "account.home and account.shell must be absolute."
        )
    groups_cfg = _mapping(account.get("groups"), "account.groups")
    _reject_extra(groups_cfg, {"mode", "ensure"}, "account.groups")
    if groups_cfg.get("mode") != "ensure":
        raise IdentityUserHandlerError(
            "Only additive account.groups mode is supported."
        )
    groups_raw = groups_cfg.get("ensure", [])
    if not isinstance(groups_raw, list) or not all(
        isinstance(value, str) for value in groups_raw
    ):
        raise IdentityUserHandlerError(
            "account.groups.ensure must be a string array."
        )
    groups = tuple(sorted({value.strip() for value in groups_raw if value.strip()}))
    reserved_groups = {
        primary_group,
        "sudo",
        "dialout",
        TOTP_GROUP,
        PASSWORD_TOTP_GROUP,
    }
    blocked_groups = sorted(set(groups) & reserved_groups)
    if blocked_groups:
        raise IdentityUserHandlerError(
            "account.groups.ensure contains policy-owned group(s): "
            + ", ".join(blocked_groups)
        )

    privilege = _mapping(params.get("privilege"), "privilege")
    _reject_extra(
        privilege,
        {"sudo", "sudo_nopasswd_managed", "dialout"},
        "privilege",
    )
    sudo = _bool(privilege.get("sudo"), "privilege.sudo")
    sudo_nopasswd = _bool(
        privilege.get("sudo_nopasswd_managed"),
        "privilege.sudo_nopasswd_managed",
    )
    dialout = _bool(privilege.get("dialout"), "privilege.dialout")
    if sudo_nopasswd and not sudo:
        raise IdentityUserHandlerError(
            "sudo_nopasswd_managed requires sudo=true."
        )

    password = _mapping(params.get("password"), "password")
    _reject_extra(
        password,
        {"has_password", "locked", "secret_policy"},
        "password",
    )
    if password.get("secret_policy") != SECRET_KEEP_LOCAL:
        raise IdentityUserHandlerError(
            "Password secret policy must be keep-local."
        )
    password_has_hash = _bool(
        password.get("has_password"),
        "password.has_password",
    )
    locked_raw = password.get("locked")
    if locked_raw is not None and not isinstance(locked_raw, bool):
        raise IdentityUserHandlerError("password.locked must be boolean/null.")
    password_locked = locked_raw

    totp = _mapping(params.get("totp"), "totp")
    _reject_extra(
        totp,
        {"mode", "secret_policy", "secret_initialized", "secret_safe"},
        "totp",
    )
    for field_name in ("secret_initialized", "secret_safe"):
        if not isinstance(totp.get(field_name), bool):
            raise IdentityUserHandlerError(
                f"totp.{field_name} must be boolean."
            )
    if totp.get("secret_policy") != SECRET_KEEP_LOCAL:
        raise IdentityUserHandlerError("TOTP secret policy must be keep-local.")
    totp_mode = _text(totp.get("mode"), "totp.mode").lower()
    if totp_mode not in {"off", "password+totp"}:
        raise IdentityUserHandlerError(
            f"Unsupported portable TOTP mode: {totp_mode!r}."
        )

    ssh = _mapping(params.get("ssh"), "ssh")
    _reject_extra(ssh, {"authorized_keys", "access"}, "ssh")
    keys = _public_keys(ssh.get("authorized_keys"), resources)
    access_raw = _mapping(ssh.get("access"), "ssh.access")
    _reject_extra(
        access_raw,
        {"password", "public_key", "password_totp"},
        "ssh.access",
    )
    password_axis = _axis_from_template(
        access_raw.get("password"),
        "ssh.access.password",
    )
    key_axis = _axis_from_template(
        access_raw.get("public_key"),
        "ssh.access.public_key",
    )
    password_totp = _bool(
        access_raw.get("password_totp"),
        "ssh.access.password_totp",
    )
    if password_totp != (totp_mode == "password+totp"):
        raise IdentityUserHandlerError(
            "TOTP mode and ssh.access.password_totp disagree."
        )

    return _DesiredIdentity(
        username=username,
        home=home,
        primary_group=primary_group,
        shell=shell,
        groups=groups,
        sudo=sudo,
        sudo_nopasswd=sudo_nopasswd,
        dialout=dialout,
        password_has_hash=password_has_hash,
        password_locked=password_locked,
        totp_mode=totp_mode,
        public_keys=keys,
        access=UserAccessPolicy(
            password=password_axis,
            public_key=key_axis,
            password_totp=password_totp,
        ),
    )


def _fingerprints(username: str) -> tuple[str, ...]:
    return tuple(sorted(
        entry.fingerprint
        for entry in list_authorized_keys(username)
        if entry.valid and entry.fingerprint
    ))


def _plan_state(username: str) -> _PlanState:
    try:
        user_entry = pwd.getpwnam(username)
        primary_group = grp.getgrgid(user_entry.pw_gid).gr_name
    except KeyError as exc:
        raise IdentityUserHandlerError(
            f"Cannot inspect destination account identity: {username}"
        ) from exc
    pwd_state = password_state(username)
    totp = totp_state(username)
    policy = load_access_policy(username)
    return _PlanState(
        username=username,
        home=user_entry.pw_dir,
        primary_group=primary_group,
        shell=sshMng.getUserShell(username) or "",
        groups=get_user_groups(username),
        sudo_group=bool(sshMng.is_sudoer(username)),
        sudo_effective=effective_sudo(username),
        sudo_nopasswd=sshMng.has_sudo_nopasswd(username),
        password_has_hash=pwd_state.has_password,
        password_locked=pwd_state.locked,
        key_fingerprints=_fingerprints(username),
        access=policy,
        access_status=access_live_status(username, policy),
        totp_secret_ready=bool(
            totp.package_installed
            and totp.pam_module_installed
            and totp.pam_sshd_enabled
            and totp.user_secret_present
            and totp.user_secret_safe
        ),
        password_totp_required=bool(
            legacy_password_totp_required()
            or password_user_enabled(username)
        ),
        key_totp_enabled=bool(key_totp_user_enabled(username)),
    )


def _snapshot_file(path: Path) -> _FileSnapshot:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return _FileSnapshot(path=path, existed=False)
    except OSError as exc:
        raise IdentityUserHandlerError(
            f"Cannot inspect desired policy file: {type(exc).__name__}"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise IdentityUserHandlerError(f"Unsafe desired policy path: {path}")
    if st.st_size > _MAX_DESIRED_BYTES:
        raise IdentityUserHandlerError("Desired policy file is too large.")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise IdentityUserHandlerError(
            f"Cannot snapshot desired policy: {type(exc).__name__}"
        ) from exc
    return _FileSnapshot(
        path=path,
        existed=True,
        data=data,
        mode=stat.S_IMODE(st.st_mode),
    )


def _restore_file(snapshot: _FileSnapshot) -> None:
    path = snapshot.path
    if not snapshot.existed:
        try:
            current = path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise IdentityUserHandlerError(
                f"Cannot inspect desired policy rollback path: {type(exc).__name__}"
            ) from exc
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode):
            raise IdentityUserHandlerError(
                f"Unsafe desired policy rollback path: {path}"
            )
        path.unlink()
        return

    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise IdentityUserHandlerError(
            f"Unsafe desired policy directory: {path.parent}"
        )
    try:
        current = path.lstat()
    except FileNotFoundError:
        current = None
    except OSError as exc:
        raise IdentityUserHandlerError(
            f"Cannot inspect desired policy rollback target: {type(exc).__name__}"
        ) from exc
    if current is not None and (
        stat.S_ISLNK(current.st_mode)
        or not stat.S_ISREG(current.st_mode)
    ):
        raise IdentityUserHandlerError(
            f"Unsafe desired policy rollback target: {path}"
        )
    fd = -1
    temp_name = ""
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            dir=path.parent,
        )
        os.fchmod(fd, snapshot.mode)
        view = memoryview(snapshot.data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise IdentityUserHandlerError(
                    "Short write restoring desired policy."
                )
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp_name, path)
        temp_name = ""
    finally:
        if fd >= 0:
            os.close(fd)
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def _desired_fingerprints(desired: _DesiredIdentity) -> tuple[str, ...]:
    result: list[str] = []
    for line in desired.public_keys:
        parsed = parse_authorized_key_line(line)
        if parsed is None or not parsed.valid:
            raise IdentityUserHandlerError("Invalid desired public key.")
        result.append(parsed.fingerprint)
    return tuple(sorted(result))


def _differences(
    current: _PlanState,
    desired: _DesiredIdentity,
) -> tuple[str, ...]:
    differences: list[str] = []
    if current.home != desired.home:
        raise IdentityUserHandlerError(
            f"Destination home {current.home!r} does not match template "
            f"{desired.home!r}; home migration is not supported."
        )
    if current.primary_group != desired.primary_group:
        raise IdentityUserHandlerError(
            f"Destination primary group {current.primary_group!r} does not "
            f"match template {desired.primary_group!r}; primary-group migration "
            "is not supported."
        )
    if current.sudo_effective is None:
        raise IdentityUserHandlerError(
            "Cannot determine effective sudo state for destination user."
        )
    if (
        desired.sudo is False
        and current.sudo_effective is True
        and not current.sudo_group
    ):
        raise IdentityUserHandlerError(
            "Destination has external/effective sudo outside the managed sudo "
            "group; remove it manually before applying a non-sudo template."
        )
    if current.shell != desired.shell:
        differences.append("shell")
    missing_groups = sorted(set(desired.groups) - set(current.groups))
    if missing_groups:
        differences.append(f"groups+{len(missing_groups)}")
    if ("dialout" in current.groups) != desired.dialout:
        differences.append("dialout")
    if current.sudo_effective is None or current.sudo_effective != desired.sudo:
        differences.append("sudo")
    if current.sudo_nopasswd != desired.sudo_nopasswd:
        differences.append("sudo-nopasswd")
    if desired.password_has_hash:
        if current.password_has_hash is not True:
            raise IdentityUserHandlerError(
                "Template requires a local Unix password hash; create it locally first."
            )
        if (
            desired.password_locked is not None
            and current.password_locked != desired.password_locked
        ):
            differences.append("password-lock")
    desired_fps = set(_desired_fingerprints(desired))
    if not desired_fps.issubset(set(current.key_fingerprints)):
        differences.append("authorized-keys")
    if current.access != desired.access or current.access_status != "effective":
        differences.append("ssh-access")

    # Guard the effective post-apply login surface before any mutation. Password
    # secrets are keep-local, so a template with no source password never
    # deletes a destination password hash; otherwise the exported lock state is
    # authoritative. Public keys are additive, so existing destination keys
    # remain usable when the target policy permits them.
    final_has_password = bool(current.password_has_hash)
    final_locked = current.password_locked
    if desired.password_has_hash and desired.password_locked is not None:
        final_locked = desired.password_locked
    password_path = (
        desired.access.password.mode != MODE_OFF
        and final_has_password
        and final_locked is False
    )
    key_path = (
        desired.access.public_key.mode != MODE_OFF
        and bool(set(current.key_fingerprints) | desired_fps)
    )
    if not password_path and not key_path:
        raise IdentityUserHandlerError(
            "Identity template would leave no supported SSH login path."
        )
    if desired.totp_mode == "password+totp":
        if current.key_totp_enabled:
            raise IdentityUserHandlerError(
                "Destination has key+TOTP enabled; password+TOTP template cannot be applied."
            )
        if not current.totp_secret_ready or not current.password_totp_required:
            raise IdentityUserHandlerError(
                "Password+TOTP template requires an existing safe local TOTP "
                "secret and effective PASSWORD+TOTP PAM binding; initialize it "
                "with the SSH security wizard first."
            )
    else:
        if current.key_totp_enabled or current.password_totp_required:
            raise IdentityUserHandlerError(
                "Template expects TOTP off, but destination still has an active "
                "TOTP binding. Disable/detach TOTP through the SSH security wizard first."
            )
    return tuple(differences)


class IdentityUserHandler:
    capability = CAPABILITY

    def __init__(
        self,
        *,
        acknowledge=None,
        access_paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
    ) -> None:
        self.acknowledge = acknowledge
        self.access_paths = access_paths
        self._runtime: dict[tuple[str, str], _RuntimeMutation] = {}

    def plan(
        self,
        operation: Operation,
        *,
        context: PlanContext,
        resources: ResourceStore,
    ) -> tuple[Change, ...]:
        desired = _desired_identity(operation, resources)
        from libs.app.user_access_profiles import terminal_restricted
        if terminal_restricted(desired.username):
            raise IdentityUserHandlerError("SMB-only identity cannot be changed by a terminal access template.")
        current = _plan_state(desired.username)
        diff = _differences(current, desired)
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                before=current,
                after=desired,
                risk=ChangeRisk.GUARDED,
                reason=(
                    "identity drift: " + ", ".join(diff)
                    if diff
                    else "identity already matches template"
                ),
                changed=bool(diff),
            ),
        )

    def snapshot(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> _IdentitySnapshot:
        username = operation.subject
        return _IdentitySnapshot(
            state=_plan_state(username),
            authorized_keys=snapshot_authorized_keys(username),
            desired_v3=_snapshot_file(
                desired_path(username, self.access_paths)
            ),
            desired_v1=_snapshot_file(
                legacy_desired_path(username, self.access_paths)
            ),
        )

    def precondition(
        self,
        operation: Operation,
        change: Change,
        snapshot: _IdentitySnapshot,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        from libs.app.user_access_profiles import terminal_restricted
        if terminal_restricted(_desired_identity(operation, resources).username):
            return False
        if not isinstance(snapshot, _IdentitySnapshot):
            return False
        # The snapshot is captured under the executor lock. Require it to still
        # equal the exact state used by Plan before any mutation starts.
        return snapshot.state == change.before

    def apply(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        desired = _desired_identity(operation, resources)
        from libs.app.user_access_profiles import terminal_restricted
        if terminal_restricted(desired.username):
            raise IdentityUserHandlerError("SMB-only identity cannot be changed by a terminal access template.")
        before = change.before
        if not isinstance(before, _PlanState):
            raise IdentityUserHandlerError("Invalid identity plan state.")
        access_change = (
            before.access != desired.access
            or before.access_status != "effective"
        )
        if access_change and self.acknowledge is None:
            raise IdentityUserHandlerError(
                "SSH access change requires fresh-session acknowledgement."
            )

        runtime = _RuntimeMutation()
        runtime_key = (context.run_id, operation.operation_id)
        self._runtime[runtime_key] = runtime

        current_groups = set(before.groups)
        for group in desired.groups:
            if group not in current_groups and ensure_user_group(
                desired.username,
                group,
            ):
                runtime.generic_groups_added.append(group)

        has_dialout = "dialout" in current_groups
        if desired.dialout and not has_dialout:
            runtime.dialout_added = ensure_user_group(
                desired.username,
                "dialout",
            )
        elif not desired.dialout and has_dialout:
            runtime.dialout_removed = remove_user_group(
                desired.username,
                "dialout",
            )

        if desired.sudo and before.sudo_effective is False:
            error = sshMng.add_sudo_privileges(desired.username)
            if error:
                raise IdentityUserHandlerError("Cannot add sudo privilege.")
            runtime.sudo_added = True
        elif (
            not desired.sudo
            and before.sudo_effective is True
            and before.sudo_group
        ):
            error = sshMng.remove_sudo_privileges(desired.username)
            if error:
                raise IdentityUserHandlerError("Cannot remove sudo privilege.")
            runtime.sudo_removed = True

        if before.sudo_nopasswd != desired.sudo_nopasswd:
            error = sshMng.enforce_sudo_nopasswd(
                desired.username,
                desired.sudo_nopasswd,
            )
            if error:
                raise IdentityUserHandlerError(
                    "Cannot update managed sudo NOPASSWD policy."
                )

        if before.shell != desired.shell:
            error = sshMng.setUserShell(
                desired.username,
                desired.shell,
            )
            if error:
                raise IdentityUserHandlerError("Cannot update login shell.")

        ensure_authorized_keys(
            desired.username,
            desired.public_keys,
        )

        if (
            desired.password_has_hash
            and desired.password_locked is not None
            and before.password_locked != desired.password_locked
        ):
            if desired.password_locked:
                error = sshMng.lockSystemUserPwd(desired.username)
            else:
                error = sshMng.unlockSystemUserPwd(desired.username)
            if error:
                raise IdentityUserHandlerError(
                    "Cannot update Unix password lock state."
                )

        if access_change:
            result = apply_policy(
                desired.username,
                desired.access,
                paths=self.access_paths,
                acknowledge=self.acknowledge,
            )
            if result.status == "ROLLED_BACK":
                raise IdentityUserHandlerError(
                    "SSH access policy acknowledgement timed out and was rolled back."
                )
            if result.status == "APPLIED":
                runtime.access_backup = result.backup

            # Persist desired policy only after the live backend has completed.
            save_access_policy(
                desired.username,
                desired.access,
                self.access_paths,
            )

    def verify(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        desired = _desired_identity(operation, resources)
        current = _plan_state(desired.username)
        try:
            return not _differences(current, desired)
        except IdentityUserHandlerError:
            return False

    def rollback(
        self,
        operation: Operation,
        change: Change,
        snapshot: _IdentitySnapshot,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        if not isinstance(snapshot, _IdentitySnapshot):
            raise IdentityUserHandlerError("Invalid identity rollback snapshot.")
        runtime_key = (context.run_id, operation.operation_id)
        runtime = self._runtime.pop(runtime_key, _RuntimeMutation())
        errors: list[str] = []

        def attempt(label: str, fn) -> None:
            try:
                fn()
            except Exception as exc:
                errors.append(f"{label}:{type(exc).__name__}")

        if runtime.access_backup:
            attempt(
                "ssh-access",
                lambda: restore_live_backup(
                    operation.subject,
                    runtime.access_backup,
                    paths=self.access_paths,
                ),
            )

        attempt("desired-v3", lambda: _restore_file(snapshot.desired_v3))
        attempt("desired-v1", lambda: _restore_file(snapshot.desired_v1))
        attempt(
            "authorized-keys",
            lambda: restore_authorized_keys(snapshot.authorized_keys),
        )

        before = snapshot.state
        pwd = password_state(operation.subject)
        if (
            before.password_has_hash is True
            and before.password_locked is not None
            and pwd.has_password is True
            and pwd.locked != before.password_locked
        ):
            attempt(
                "password-lock",
                lambda: _raise_error(
                    (
                        sshMng.lockSystemUserPwd(operation.subject)
                        if before.password_locked
                        else sshMng.unlockSystemUserPwd(operation.subject)
                    ),
                    "password-lock",
                ),
            )

        attempt(
            "sudo-nopasswd",
            lambda: _raise_error(
                sshMng.enforce_sudo_nopasswd(
                    operation.subject,
                    before.sudo_nopasswd,
                ),
                "sudo-nopasswd",
            ),
        )

        if runtime.sudo_added:
            attempt(
                "sudo-remove",
                lambda: _raise_error(
                    sshMng.remove_sudo_privileges(operation.subject),
                    "sudo-remove",
                ),
            )
        elif runtime.sudo_removed:
            attempt(
                "sudo-add",
                lambda: _raise_error(
                    sshMng.add_sudo_privileges(operation.subject),
                    "sudo-add",
                ),
            )

        if runtime.dialout_added:
            attempt(
                "dialout-remove",
                lambda: remove_user_group(operation.subject, "dialout"),
            )
        elif runtime.dialout_removed:
            attempt(
                "dialout-add",
                lambda: ensure_user_group(operation.subject, "dialout"),
            )

        for group in reversed(runtime.generic_groups_added):
            attempt(
                f"group-remove:{group}",
                lambda group=group: remove_user_group(
                    operation.subject,
                    group,
                ),
            )

        if sshMng.getUserShell(operation.subject) != before.shell:
            attempt(
                "shell",
                lambda: _raise_error(
                    sshMng.setUserShell(
                        operation.subject,
                        before.shell,
                    ),
                    "shell",
                ),
            )

        if errors:
            raise IdentityUserHandlerError(
                "Identity rollback incomplete: " + ", ".join(errors)
            )


def _raise_error(value: str | None, label: str) -> None:
    if value:
        raise IdentityUserHandlerError(
            f"{label} operation failed."
        )
