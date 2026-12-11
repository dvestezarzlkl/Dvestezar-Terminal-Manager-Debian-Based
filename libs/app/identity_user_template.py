"""Read-only export of a local Unix/SSH identity to Desired-State.

The export intentionally contains no password hash, private SSH key or TOTP
secret. Secret-bearing prerequisites remain local unless a later, separate
identity-vault contract is explicitly selected.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import tempfile
from typing import Any, Mapping

from libs.JBLibs.desired_state import parse_document
from libs.JBLibs.ssh_security import (
    effective_sudo,
    inspect_admin_accounts,
    list_authorized_keys,
    password_state,
    totp_state,
)

from libs.app.menus.app_30_ssh.totp_manager import (
    PASSWORD_TOTP_GROUP,
    TOTP_GROUP,
    password_user_enabled,
    user_enabled as key_totp_user_enabled,
)
from libs.app.menus.app_30_ssh.user_access_policy import (
    MODE_CIDR,
    MODE_INHERIT,
    MODE_OFF,
    AccessAxisPolicy,
    UserAccessPolicyError,
    live_status as user_access_live_status,
    load_policy as load_user_access_policy,
    resolve_axis_sources,
)


CAPABILITY = "identity.user"
TEMPLATE_VERSION = 1
TEMPLATE_TARGET_PREFIX = "__template__:identity.user:"
SECRET_KEEP_LOCAL = "keep-local"
KEY_MODE_ENSURE = "ensure"
DEFAULT_TEMPLATE_DIR = Path("/etc/jb_sys_apps/identity_templates")
MAX_TEMPLATE_BYTES = 8 * 1024 * 1024


class IdentityUserTemplateError(RuntimeError):
    pass


@dataclass(frozen=True)
class UserTemplateExport:
    username: str
    document: Mapping[str, Any]
    warnings: tuple[str, ...]
    portable: bool

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(
            self.document,
            indent=indent,
            sort_keys=True,
            ensure_ascii=False,
        ) + "\n"


def _group_names(username: str, primary_gid: int) -> tuple[str, tuple[str, ...]]:
    try:
        primary = grp.getgrgid(primary_gid).gr_name
    except KeyError as exc:
        raise IdentityUserTemplateError(
            f"Primary group GID {primary_gid} is unavailable for {username}."
        ) from exc

    groups = {primary}
    for item in grp.getgrall():
        if username in item.gr_mem:
            groups.add(item.gr_name)
    return primary, tuple(sorted(groups))


def _axis_dict(
    axis: AccessAxisPolicy,
    *,
    warnings: list[str],
    label: str,
) -> dict[str, Any]:
    resolved: tuple[str, ...] = ()
    if axis.mode == MODE_CIDR:
        try:
            resolved = resolve_axis_sources(axis)
        except UserAccessPolicyError as exc:
            warnings.append(
                f"{label} CIDR cannot be resolved: {type(exc).__name__}"
            )
    return {
        "mode": axis.mode,
        "source_lists": list(axis.source_lists),
        "sources": list(axis.sources),
        "resolved_sources": list(resolved),
    }


def _admin_flags(username: str) -> tuple[bool | None, bool]:
    sudo = effective_sudo(username)
    nopasswd = False
    for state in inspect_admin_accounts():
        if state.username == username:
            nopasswd = bool(state.sudo_nopasswd_managed)
            if sudo is None:
                sudo = state.effective_sudo
            break
    return sudo, nopasswd


def _resource_name(public_line: str) -> str:
    digest = hashlib.sha256(public_line.encode("utf-8")).hexdigest()
    return f"ssh-key-{digest[:16]}"


def export_user_template(
    username: str,
    *,
    now: datetime | None = None,
) -> UserTemplateExport:
    name = str(username or "").strip()
    if not name:
        raise IdentityUserTemplateError("Username must not be empty.")
    if name == "root":
        raise IdentityUserTemplateError(
            "Root uses the dedicated guarded root policy and is not exportable "
            "as a generic identity.user template."
        )

    try:
        user = pwd.getpwnam(name)
    except KeyError as exc:
        raise IdentityUserTemplateError(
            f"System user does not exist: {name}"
        ) from exc

    warnings: list[str] = []
    primary_group, all_groups = _group_names(name, user.pw_gid)

    internal_groups = {
        primary_group,
        "sudo",
        "dialout",
        TOTP_GROUP,
        PASSWORD_TOTP_GROUP,
    }
    groups_ensure = tuple(
        group
        for group in all_groups
        if group not in internal_groups
    )
    sudo, sudo_nopasswd = _admin_flags(name)
    if sudo is None:
        warnings.append("Effective sudo state could not be verified.")

    password = password_state(name)
    if password.has_password is None or password.locked is None:
        warnings.append("Unix password state could not be verified.")

    totp = totp_state(name)
    key_totp = key_totp_user_enabled(name)
    password_totp = password_user_enabled(name)
    if key_totp and password_totp:
        totp_mode = "drift"
        warnings.append("User is in both key+TOTP and password+TOTP groups.")
    elif password_totp:
        totp_mode = "password+totp"
    elif key_totp:
        totp_mode = "key+totp"
    else:
        totp_mode = "off"

    if (key_totp or password_totp) and not (
        totp.user_secret_present and totp.user_secret_safe
    ):
        warnings.append("TOTP policy is active but the local secret is unavailable/unsafe.")

    try:
        access = load_user_access_policy(name)
    except UserAccessPolicyError as exc:
        raise IdentityUserTemplateError(
            f"Cannot load SSH access policy for {name}: {type(exc).__name__}"
        ) from exc
    live = user_access_live_status(name, access)
    if live != "effective":
        raise IdentityUserTemplateError(
            f"SSH access policy is not effective for {name}: {live}"
        )

    password_axis = _axis_dict(
        access.password,
        warnings=warnings,
        label="password",
    )
    key_axis = _axis_dict(
        access.public_key,
        warnings=warnings,
        label="public-key",
    )
    if access.password.mode == MODE_INHERIT:
        warnings.append(
            "Password SSH access inherits host-global policy; template is not fully portable."
        )
    if access.public_key.mode == MODE_INHERIT:
        warnings.append(
            "Public-key SSH access inherits host-global policy; template is not fully portable."
        )
    if bool(access.password_totp) != bool(password_totp):
        warnings.append(
            "Desired password+TOTP policy differs from live TOTP group membership."
        )

    resources: dict[str, dict[str, str]] = {}
    key_refs: list[dict[str, str]] = []
    invalid_key_lines = 0
    for entry in list_authorized_keys(name):
        if not entry.valid:
            invalid_key_lines += 1
            continue
        resource = _resource_name(entry.line)
        resources.setdefault(
            resource,
            {
                "encoding": "text",
                "value": entry.line,
                "media_type": "application/x-openssh-public-key",
            },
        )
        key_refs.append(
            {
                "resource": resource,
                "fingerprint": entry.fingerprint,
            }
        )
    if invalid_key_lines:
        warnings.append(
            f"{invalid_key_lines} active authorized_keys line(s) could not be parsed."
        )
    if access.public_key.mode != MODE_OFF and not key_refs:
        warnings.append(
            "Public-key SSH access is enabled but no valid active authorized key exists."
        )

    if access.password.mode != MODE_OFF and password.has_password is False:
        warnings.append(
            "Password SSH access is enabled but no Unix password hash exists."
        )

    source_time = now or datetime.now().astimezone()
    if source_time.tzinfo is None:
        source_time = source_time.astimezone()

    params = {
        "account": {
            "home": user.pw_dir,
            "shell": user.pw_shell,
            "primary_group": primary_group,
            "groups": {
                # Safe export default: require these groups but do not delete
                # unrelated destination-host memberships.
                "mode": "ensure",
                "ensure": list(groups_ensure),
            },
        },
        "privilege": {
            "sudo": sudo,
            "sudo_nopasswd_managed": sudo_nopasswd,
            "dialout": "dialout" in all_groups,
        },
        "password": {
            "has_password": password.has_password,
            "locked": password.locked,
            "secret_policy": SECRET_KEEP_LOCAL,
        },
        "totp": {
            "mode": totp_mode,
            "secret_policy": SECRET_KEEP_LOCAL,
            "secret_initialized": bool(totp.user_secret_present),
            "secret_safe": bool(totp.user_secret_safe),
        },
        "ssh": {
            "authorized_keys": {
                "mode": KEY_MODE_ENSURE,
                "keys": key_refs,
            },
            "access": {
                "password": password_axis,
                "public_key": key_axis,
                "password_totp": bool(access.password_totp),
            },
        },
    }

    portable = not warnings
    raw: dict[str, Any] = {
        "format": "jb-desired-state",
        "version": 1,
        "metadata": {
            "kind": "identity.user-template",
            "template_version": TEMPLATE_VERSION,
            "name": name,
            "exported_at": source_time.isoformat(),
            "binding": "required",
            "portable": portable,
            "warnings": list(warnings),
        },
        "targets": [
            {
                # Template documents are intentionally inert until an import
                # workflow binds them to a real device selector.
                "selectors": [
                    {
                        "kind": "device",
                        "value": f"{TEMPLATE_TARGET_PREFIX}{name}",
                    }
                ],
                "operations": [
                    {
                        "id": f"identity.user:{name}",
                        "capability": CAPABILITY,
                        "action": "ensure",
                        "subject": name,
                        "params": params,
                    }
                ],
            }
        ],
        "resources": resources,
    }

    # Validate the exported object through the same parser used by consumers.
    parse_document(raw, source=f"identity-export:{name}")
    try:
        json.dumps(raw, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise IdentityUserTemplateError(
            "Exported identity template is not JSON serializable."
        ) from exc

    return UserTemplateExport(
        username=name,
        document=raw,
        warnings=tuple(warnings),
        portable=portable,
    )


def _validate_template_raw(
    raw: Mapping[str, Any],
    *,
    require_portable: bool = True,
) -> tuple[str, Mapping[str, Any]]:
    try:
        document = parse_document(raw, source="identity-template")
    except Exception as exc:
        raise IdentityUserTemplateError(
            f"Invalid Desired-State template: {type(exc).__name__}"
        ) from exc

    metadata = raw.get("metadata")
    if not isinstance(metadata, Mapping):
        raise IdentityUserTemplateError("Identity template metadata is missing.")
    if metadata.get("kind") != "identity.user-template":
        raise IdentityUserTemplateError("Unexpected identity template kind.")
    if metadata.get("template_version") != TEMPLATE_VERSION:
        raise IdentityUserTemplateError("Unsupported identity template version.")
    if require_portable and metadata.get("portable") is not True:
        raise IdentityUserTemplateError(
            "Identity template is not portable and cannot be imported."
        )
    if len(document.targets) != 1:
        raise IdentityUserTemplateError(
            "Identity template must contain exactly one target block."
        )
    block = document.targets[0]
    if len(block.selectors) != 1:
        raise IdentityUserTemplateError(
            "Identity template must contain exactly one target selector."
        )
    selector = block.selectors[0]
    if selector.kind.value != "device" or not selector.value.startswith(
        TEMPLATE_TARGET_PREFIX
    ):
        raise IdentityUserTemplateError(
            "Identity template is already bound or has an invalid target."
        )
    if len(block.operations) != 1:
        raise IdentityUserTemplateError(
            "Identity template must contain exactly one identity operation."
        )
    operation = block.operations[0]
    if operation.capability != CAPABILITY or operation.action != "ensure":
        raise IdentityUserTemplateError(
            "Identity template contains an unsupported operation."
        )
    username = operation.subject.strip()
    if not username or username == "root":
        raise IdentityUserTemplateError(
            "Root/empty identity is not supported by generic user templates."
        )
    if metadata.get("name") != username:
        raise IdentityUserTemplateError(
            "Identity template metadata name does not match the operation subject."
        )
    expected_selector = f"{TEMPLATE_TARGET_PREFIX}{username}"
    if selector.value != expected_selector:
        raise IdentityUserTemplateError(
            "Identity template selector does not match the operation subject."
        )
    return username, raw


def bind_template_document(
    raw: Mapping[str, Any],
    device_id: str,
    *,
    require_portable: bool = True,
) -> dict[str, Any]:
    """Bind one inert user template to one exact host identity.

    Binding is explicit and returns a deep JSON copy. The source template is
    never modified in-place.
    """
    username, _ = _validate_template_raw(
        raw,
        require_portable=require_portable,
    )
    target = str(device_id or "").strip()
    if not target or target.startswith(TEMPLATE_TARGET_PREFIX):
        raise IdentityUserTemplateError("A real device identity is required.")

    try:
        bound = json.loads(json.dumps(raw, ensure_ascii=False))
    except (TypeError, ValueError) as exc:
        raise IdentityUserTemplateError(
            "Identity template is not JSON serializable."
        ) from exc

    bound["targets"][0]["selectors"] = [
        {"kind": "device", "value": target}
    ]
    metadata = dict(bound.get("metadata") or {})
    metadata["binding"] = "bound"
    metadata["bound_device_id"] = target
    metadata["bound_username"] = username
    bound["metadata"] = metadata
    parse_document(bound, source=f"identity-bound:{username}@{target}")
    return bound


def template_path(
    username: str,
    *,
    directory: Path = DEFAULT_TEMPLATE_DIR,
) -> Path:
    name = str(username or "").strip()
    if (
        not name
        or name in {".", ".."}
        or "/" in name
        or "\\" in name
        or "\x00" in name
    ):
        raise IdentityUserTemplateError("Invalid template username.")
    return directory / f"{name}.json"


def template_username(
    raw: Mapping[str, Any],
    *,
    require_portable: bool = True,
) -> str:
    username, _ = _validate_template_raw(
        raw,
        require_portable=require_portable,
    )
    return username


def save_user_template_document(
    raw: Mapping[str, Any],
    *,
    path: Path | None = None,
    require_portable: bool = True,
) -> Path:
    """Persist one validated inert template atomically as root-owned local state."""
    username, _ = _validate_template_raw(
        raw,
        require_portable=require_portable,
    )
    target = path or template_path(username)
    parent = target.parent
    try:
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        parent_stat = parent.lstat()
    except OSError as exc:
        raise IdentityUserTemplateError(
            f"Cannot prepare identity template directory: {type(exc).__name__}"
        ) from exc
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        raise IdentityUserTemplateError("Unsafe identity template directory.")
    if parent_stat.st_uid != os.geteuid():
        raise IdentityUserTemplateError(
            "Identity template directory has an unexpected owner."
        )
    try:
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise IdentityUserTemplateError(
            f"Cannot secure identity template directory: {type(exc).__name__}"
        ) from exc
    try:
        target_stat = target.lstat()
    except FileNotFoundError:
        target_stat = None
    except OSError as exc:
        raise IdentityUserTemplateError(
            f"Cannot inspect identity template target: {type(exc).__name__}"
        ) from exc
    if target_stat is not None and (
        stat.S_ISLNK(target_stat.st_mode)
        or not stat.S_ISREG(target_stat.st_mode)
    ):
        raise IdentityUserTemplateError("Refusing unsafe template target.")
    if target_stat is not None and target_stat.st_uid != os.geteuid():
        raise IdentityUserTemplateError(
            "Identity template target has an unexpected owner."
        )

    try:
        payload = (
            json.dumps(
                raw,
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IdentityUserTemplateError(
            "Identity template is not JSON serializable."
        ) from exc
    if len(payload) > MAX_TEMPLATE_BYTES:
        raise IdentityUserTemplateError("Identity template is too large.")

    fd = -1
    temp_name = ""
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            dir=parent,
        )
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise IdentityUserTemplateError(
                    "Short write while saving identity template."
                )
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp_name, target)
        temp_name = ""
        dir_fd = os.open(
            parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise IdentityUserTemplateError(
            f"Cannot save identity template: {type(exc).__name__}"
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return target


def save_user_template(
    exported: UserTemplateExport,
    *,
    path: Path | None = None,
) -> Path:
    """Persist an exported template, including non-portable diagnostic exports."""
    return save_user_template_document(
        exported.document,
        path=path,
        require_portable=False,
    )

def load_user_template(
    path: Path,
    *,
    require_portable: bool = True,
) -> dict[str, Any]:
    """Load one inert template from a bounded regular file without following links."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise IdentityUserTemplateError(
            f"Cannot open identity template: {type(exc).__name__}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IdentityUserTemplateError(
                "Identity template source is not a regular file."
            )
        if st.st_size > MAX_TEMPLATE_BYTES:
            raise IdentityUserTemplateError("Identity template is too large.")
        data = bytearray()
        while len(data) <= MAX_TEMPLATE_BYTES:
            chunk = os.read(
                fd,
                min(65536, MAX_TEMPLATE_BYTES + 1 - len(data)),
            )
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > MAX_TEMPLATE_BYTES:
            raise IdentityUserTemplateError("Identity template is too large.")
    finally:
        os.close(fd)

    try:
        raw = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IdentityUserTemplateError(
            f"Invalid identity template JSON: {type(exc).__name__}"
        ) from exc
    if not isinstance(raw, Mapping):
        raise IdentityUserTemplateError("Identity template root must be an object.")
    _validate_template_raw(raw, require_portable=require_portable)
    return dict(raw)
