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
import pwd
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
    load_policy as load_user_access_policy,
    resolve_axis_sources,
)


CAPABILITY = "identity.user"
TEMPLATE_VERSION = 1
TEMPLATE_TARGET_PREFIX = "__template__:identity.user:"
SECRET_KEEP_LOCAL = "keep-local"
KEY_MODE_ENSURE = "ensure"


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
