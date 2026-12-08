"""Interactive idempotent SSH administrator security wizard."""
from __future__ import annotations

from ipaddress import IPv4Address
from math import ceil
from time import time

from .lng.default import *
from libs.JBLibs.c_menu import onSelReturn
from libs.JBLibs.helper import getInterfaces, loadLng
loadLng()

from libs.JBLibs.input import (
    anyKey,
    confirm,
    edit_ip_cidr_list,
    select,
    select_item,
)
from libs.JBLibs.session_ack import is_pending_acknowledged
from libs.JBLibs.ssh_security import (
    authorized_key_count,
    get_ssh_ports,
    inspect_admin_accounts,
    password_state,
    totp_state,
)
from libs.JBLibs.systemUserManager import sshMng, sshUser
from libs.JBLibs.term import clearRow, cls, savePos, sleep_ms
from libs.app.network_lists import load as load_network_lists
from libs.app.runtime_lock import runtime_operation

from .security_policy import (
    RootSshPolicy,
    RootSshPolicyError,
    SshSecurityPaths,
    apply_root_policy,
    fallback_admins,
    load_policy as load_root_policy,
    render_root_sshd,
    resolve_sources as resolve_root_sources,
    save_policy as save_root_policy,
)
from .security_profiles import (
    PROFILE_KEY_ONLY,
    PROFILE_LABELS,
    PROFILE_PASSWORD_TOTP,
    PROFILE_PASSWORD_TOTP_OR_KEY,
    assess_profile,
    effective_totp_required,
)
from .security_summary import summarize_account
from .security_wizard import (
    build_user_policy,
    profile_is_cidr_hardened,
    profile_uses_key,
    profile_uses_password,
)
from .totp_manager import (
    TotpManagerError,
    TotpPaths,
    disable_password_user,
    disable_user as disable_key_totp,
    install_package,
    initialize_user,
    legacy_password_totp_required,
    managed_user_enabled,
    password_user_enabled,
    prepare_password_user,
    user_enabled as key_totp_user_enabled,
)
from .user_access_policy import (
    MODE_ANY,
    MODE_CIDR,
    AccessAxisPolicy,
    UserAccessPolicy,
    UserAccessPolicyError,
    UserAccessPolicyPaths,
    apply_policy,
    candidate_config,
    load_policy as load_user_policy,
    resolve_axis_sources,
    save_policy as save_user_policy,
)


class SecurityWizardError(RuntimeError):
    pass


def _admin_state(username: str):
    for state in inspect_admin_accounts():
        if state.username == username:
            return state
    raise SecurityWizardError(
        TXT_SECURITY_WIZARD_ACCOUNT_DISAPPEARED.format(user=username)
    )


def _profile_label(profile: str) -> str:
    return PROFILE_LABELS.get(profile, profile or TXT_ADMIN_UNKNOWN)


def _select_account():
    states = tuple(inspect_admin_accounts())
    items = []
    for state in states:
        managed_totp = managed_user_enabled(state.username)
        assessment = assess_profile(
            state,
            managed_totp_required=managed_totp,
        )
        effective_totp = effective_totp_required(
            state,
            managed_required=managed_totp,
        )
        summary = summarize_account(
            state,
            totp_required=effective_totp,
            source_restricted=assessment.hardened,
            profile_secure=assessment.matches,
        )
        items.append(select_item(
            TXT_SECURITY_WIZARD_ACCOUNT_ROW.format(
                user=state.username,
                role=summary.role,
                profile=_profile_label(assessment.profile),
                risk=summary.risk,
            ),
            data=state.username,
        ))
    result = select(
        TXT_SECURITY_WIZARD_ACCOUNT_HELP,
        items,
        title=TXT_SECURITY_WIZARD_TITLE,
        processingText="",
    ).item
    return None if result is None else str(result.data)


def _select_profile(username: str):
    profiles = [PROFILE_KEY_ONLY] if username == "root" else [
        PROFILE_PASSWORD_TOTP,
        PROFILE_KEY_ONLY,
        PROFILE_PASSWORD_TOTP_OR_KEY,
    ]
    items = [
        select_item(
            TXT_SECURITY_WIZARD_PROFILE_ROW.format(
                profile=_profile_label(profile),
                detail={
                    PROFILE_PASSWORD_TOTP: TXT_SECURITY_WIZARD_PROFILE_PASSWORD_TOTP,
                    PROFILE_KEY_ONLY: TXT_SECURITY_WIZARD_PROFILE_KEY_ONLY,
                    PROFILE_PASSWORD_TOTP_OR_KEY: TXT_SECURITY_WIZARD_PROFILE_BOTH,
                }[profile],
            ),
            data=profile,
        )
        for profile in profiles
    ]
    result = select(
        (
            TXT_SECURITY_WIZARD_ROOT_PROFILE_NOTE
            if username == "root"
            else TXT_SECURITY_WIZARD_PROFILE_HELP
        ),
        items,
        title=TXT_SECURITY_WIZARD_PROFILE_TITLE.format(user=username),
        processingText="",
    ).item
    return None if result is None else str(result.data)


def _axis_values(axis: AccessAxisPolicy) -> str:
    if axis.mode != MODE_CIDR:
        return TXT_SECURITY_WIZARD_ANY
    try:
        values = resolve_axis_sources(axis)
    except UserAccessPolicyError as exc:
        return TXT_SECURITY_WIZARD_ERROR.format(error=exc)
    return ", ".join(values)


def _edit_cidr_axis(
    label: str,
    current: AccessAxisPolicy,
) -> AccessAxisPolicy | None:
    network_cfg = load_network_lists()
    available = tuple(sorted(network_cfg.lists))
    selected = set(current.source_lists)
    missing = selected.difference(available)
    if missing:
        raise SecurityWizardError(
            TXT_SECURITY_WIZARD_MISSING_LIST.format(
                lists=", ".join(sorted(missing))
            )
        )

    while True:
        items = [
            select_item(
                TXT_ROOT_LIST_CHOICE.format(
                    mark="x" if name in selected else " ",
                    name=name,
                    count=len(network_cfg.lists[name]),
                ),
                data=("toggle", name),
            )
            for name in available
        ]
        if items:
            items.append(None)
        items.extend([
            select_item(
                TXT_ROOT_LIST_SAVE,
                "s",
                data=("save", None),
            ),
            select_item(
                TXT_ROOT_LIST_CLEAR,
                "c",
                data=("clear", None),
            ),
        ])
        result = select(
            TXT_SECURITY_WIZARD_CIDR_LIST_HELP.format(axis=label),
            items,
            title=TXT_SECURITY_WIZARD_CIDR_LIST_TITLE.format(axis=label),
            processingText="",
        ).item
        if result is None:
            return None
        action, name = result.data
        if action == "toggle":
            if name in selected:
                selected.remove(name)
            else:
                selected.add(name)
            continue
        if action == "clear":
            selected.clear()
            continue
        break

    direct = edit_ip_cidr_list(
        current.sources,
        title=TXT_SECURITY_WIZARD_CIDR_DIRECT_TITLE.format(axis=label),
        allowEmpty=True,
    )
    if direct is None:
        return None

    candidate = AccessAxisPolicy(
        MODE_CIDR,
        tuple(name for name in available if name in selected),
        tuple(direct),
    )
    try:
        resolve_axis_sources(candidate)
    except UserAccessPolicyError as exc:
        raise SecurityWizardError(str(exc)) from exc
    return candidate


def _ensure_key(username: str) -> None:
    if authorized_key_count(username) > 0:
        return

    sshMng.repairSshFile(username)
    while authorized_key_count(username) < 1:
        user = sshUser(username)
        inactive = [key for key in user.keys if not key.included]
        items = [
            select_item(
                TXT_SECURITY_WIZARD_KEY_ACTIVATE.format(key=key.fileName),
                data=("activate", key.fileName),
            )
            for key in inactive
        ]
        if items:
            items.append(None)
        items.extend([
            select_item(
                TXT_SECURITY_WIZARD_KEY_CREATE,
                data=("create", None),
            ),
            select_item(
                TXT_SECURITY_WIZARD_KEY_IMPORT,
                data=("import", None),
            ),
        ])
        result = select(
            TXT_SECURITY_WIZARD_KEY_REQUIRED,
            items,
            title=TXT_SECURITY_WIZARD_KEY_TITLE.format(user=username),
            processingText="",
        ).item
        if result is None:
            raise SecurityWizardError(TXT_SECURITY_WIZARD_CANCELLED)
        action, key_name = result.data

        if action == "activate":
            error = sshMng.addKey(username, str(key_name))
            if error:
                raise SecurityWizardError(str(error))
            continue

        before = {key.fileName for key in user.keys}
        if action == "create":
            error = user.createCerKey()
        else:
            error = sshMng.import_certificate(username)
        if error:
            raise SecurityWizardError(str(error))

        user.refresh()
        created = [
            key for key in user.keys
            if key.fileName not in before and not key.included
        ]
        if len(created) == 1:
            error = created[0].addKey()
            if error:
                raise SecurityWizardError(str(error))

    if authorized_key_count(username) < 1:
        raise SecurityWizardError(TXT_SECURITY_WIZARD_KEY_STILL_MISSING)


def _set_password_if_missing(username: str) -> None:
    state = password_state(username)
    if state.has_password is True:
        return
    if state.has_password is None:
        raise SecurityWizardError(
            TXT_SECURITY_WIZARD_PASSWORD_UNKNOWN.format(user=username)
        )
    if not confirm(TXT_SECURITY_WIZARD_SET_PASSWORD.format(user=username)):
        raise SecurityWizardError(TXT_SECURITY_WIZARD_CANCELLED)
    error = sshMng.changeSystemUserPwd(username)
    if error:
        raise SecurityWizardError(str(error))

    # changeSystemUserPwd preserves an existing LOCK.  Only add a lock when
    # the account was previously unlocked/no-password and the new password is
    # currently live; this avoids redundant passwd -l calls on locked users.
    changed = password_state(username)
    if changed.locked is not True:
        error = sshMng.lockSystemUserPwd(username)
        if error:
            raise SecurityWizardError(str(error))


def _prepare_password_totp(username: str) -> None:
    state = _admin_state(username)
    totp = totp_state(username)

    if not totp.package_installed or not totp.pam_module_installed:
        if not confirm(TXT_SECURITY_WIZARD_INSTALL_TOTP):
            raise SecurityWizardError(TXT_SECURITY_WIZARD_CANCELLED)
        install_package()
        totp = totp_state(username)

    if not totp.user_secret_present or not totp.user_secret_safe:
        if not confirm(
            TXT_SECURITY_WIZARD_INIT_TOTP.format(user=username)
        ):
            raise SecurityWizardError(TXT_SECURITY_WIZARD_CANCELLED)
        cls()
        print(TXT_TOTP_INIT_HINT)
        initialize_user(username)
        totp = totp_state(username)

    _set_password_if_missing(username)
    pwd_state = password_state(username)

    # A key+TOTP -> password+TOTP transition is made with the Unix password
    # locked, so removing the old key-TOTP group cannot expose password-only.
    if key_totp_user_enabled(username):
        if pwd_state.locked is not True:
            error = sshMng.lockSystemUserPwd(username)
            if error:
                raise SecurityWizardError(str(error))
        disable_key_totp(username)
        pwd_state = password_state(username)

    legacy_required = legacy_password_totp_required()
    if not legacy_required and not password_user_enabled(username):
        if pwd_state.locked is not True:
            error = sshMng.lockSystemUserPwd(username)
            if error:
                raise SecurityWizardError(str(error))
        result = prepare_password_user(username)
        if result.status not in {"APPLIED", "NO_CHANGE"}:
            raise SecurityWizardError(
                TXT_SECURITY_WIZARD_TOTP_PREP_FAILED
            )

    if password_state(username).locked is True:
        error = sshMng.unlockSystemUserPwd(username)
        if error:
            raise SecurityWizardError(str(error))

    final_state = _admin_state(username)
    if not effective_totp_required(
        final_state,
        managed_required=password_user_enabled(username),
    ):
        raise SecurityWizardError(
            TXT_SECURITY_WIZARD_TOTP_NOT_EFFECTIVE
        )


def _prepare_key_only(username: str) -> None:
    _ensure_key(username)
    pwd_state = password_state(username)
    if (
        pwd_state.has_password is True
        and pwd_state.locked is not True
    ):
        error = sshMng.lockSystemUserPwd(username)
        if error:
            raise SecurityWizardError(str(error))

    if key_totp_user_enabled(username):
        disable_key_totp(username)
    if password_user_enabled(username):
        disable_password_user(username)


def _ack_remote_command(username: str, token: str) -> str:
    prefix = "" if username == "root" else "sudo "
    return f"{prefix}sys_apps ssh-ack {token}"


def _ack_auth_variants(profile: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if profile == PROFILE_PASSWORD_TOTP:
        return ((
            "PWD+TOTP",
            (
                "-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=keyboard-interactive",
            ),
        ),)
    if profile == PROFILE_KEY_ONLY:
        return ((
            "KEY",
            (
                "-o", "PreferredAuthentications=publickey",
            ),
        ),)
    if profile == PROFILE_PASSWORD_TOTP_OR_KEY:
        return (
            (
                "PWD+TOTP",
                (
                    "-o", "PubkeyAuthentication=no",
                    "-o", "PreferredAuthentications=keyboard-interactive",
                ),
            ),
            (
                "KEY",
                (
                    "-o", "PreferredAuthentications=publickey",
                ),
            ),
        )
    return (("SSH", ()),)


def _ssh_ack_commands(
    username: str,
    token: str,
    profile: str,
) -> tuple[tuple[str, str], ...]:
    ports = get_ssh_ports()
    if not ports:
        return ()

    addresses: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for interface in getInterfaces():
        name = str(getattr(interface, "name", "") or "").strip()
        ipv4 = str(getattr(interface, "ipv4", "") or "").strip()
        if not name or not ipv4:
            continue
        try:
            address = IPv4Address(ipv4)
        except ValueError:
            continue
        if address.is_loopback or address.is_unspecified:
            continue
        item = (name, str(address))
        if item not in seen:
            seen.add(item)
            addresses.append(item)

    remote = _ack_remote_command(username, token)
    variants = _ack_auth_variants(profile)
    multiple_variants = len(variants) > 1
    multiple_ports = len(ports) > 1
    commands: list[tuple[str, str]] = []
    for interface, address in addresses:
        for port in ports:
            for variant, auth_options in variants:
                parts = [
                    "ssh",
                    "-t",
                    "-o", "ControlMaster=no",
                    "-o", "ControlPath=none",
                    *auth_options,
                    "-p", str(port),
                    f"{username}@{address}",
                    f'"{remote}"',
                ]
                label = interface
                if multiple_ports:
                    label += f":{port}"
                if multiple_variants:
                    label += f" / {variant}"
                commands.append((label, " ".join(parts)))
    return tuple(commands)


def _wait_ack(
    username: str,
    token: str,
    expires_at: float,
    *,
    profile: str,
    path,
) -> bool:
    initial = max(0, ceil(expires_at - time()))
    print(TXT_SECURITY_WIZARD_ACK.format(
        user=username,
        ack_command=_ack_remote_command(username, token),
        seconds=initial,
    ))
    commands = _ssh_ack_commands(username, token, profile)
    if commands:
        print(TXT_SECURITY_WIZARD_ACK_COMMANDS)
        for label, command in commands:
            print(f"    {label}: {command}")
        print()
    savePos()
    last = None
    while True:
        if is_pending_acknowledged(token, path=path):
            clearRow(1)
            print(TXT_SECURITY_WIZARD_ACK_RECEIVED)
            return True
        remaining = max(0, ceil(expires_at - time()))
        if remaining <= 0:
            clearRow(1)
            print(TXT_SECURITY_WIZARD_ACK_TIMEOUT)
            return False
        if remaining != last:
            clearRow(1)
            print(
                TXT_SECURITY_WIZARD_ACK_WAIT.format(seconds=remaining),
                end="",
                flush=True,
            )
            last = remaining
        sleep_ms(100)


def _print_user_plan(username: str, plan) -> None:
    cls()
    print(TXT_SECURITY_WIZARD_PREVIEW_TITLE)
    print(TXT_SECURITY_WIZARD_PREVIEW_USER.format(user=username))
    print(TXT_SECURITY_WIZARD_PREVIEW_PROFILE.format(
        profile=plan.label
    ))
    print(TXT_SECURITY_WIZARD_PREVIEW_PASSWORD.format(
        mode=plan.policy.password.mode.upper(),
        sources=_axis_values(plan.policy.password),
    ))
    print(TXT_SECURITY_WIZARD_PREVIEW_KEY.format(
        mode=plan.policy.public_key.mode.upper(),
        sources=_axis_values(plan.policy.public_key),
    ))
    print(TXT_SECURITY_WIZARD_PREVIEW_TOTP.format(
        value=TXT_ADMIN_YES if plan.policy.password_totp else TXT_ADMIN_NO
    ))
    print(TXT_SECURITY_WIZARD_PREVIEW_RESULT.format(
        result="OK+" if profile_is_cidr_hardened(plan) else "OK"
    ))


def _configure_user(username: str, profile: str):
    current = load_user_policy(username)
    state = _admin_state(username)
    managed_totp = managed_user_enabled(username)
    assessment = assess_profile(
        state,
        managed_totp_required=managed_totp,
    )

    if assessment.profile == profile and assessment.matches:
        if assessment.hardened:
            return onSelReturn().okRet(
                TXT_SECURITY_WIZARD_ALREADY_OK_PLUS
            )
        if not confirm(TXT_SECURITY_WIZARD_ADD_CIDR):
            return onSelReturn().okRet(
                TXT_SECURITY_WIZARD_ALREADY_OK
            )
        want_cidr = True
    else:
        want_cidr = confirm(TXT_SECURITY_WIZARD_ADD_CIDR)

    password_axis = None
    key_axis = None
    if want_cidr and profile_uses_password(profile):
        if current.password.mode != MODE_CIDR:
            password_axis = _edit_cidr_axis(
                TXT_SECURITY_WIZARD_AXIS_PASSWORD,
                current.password,
            )
            if password_axis is None:
                return None
    if want_cidr and profile_uses_key(profile):
        if current.public_key.mode != MODE_CIDR:
            key_axis = _edit_cidr_axis(
                TXT_SECURITY_WIZARD_AXIS_KEY,
                current.public_key,
            )
            if key_axis is None:
                return None

    plan = build_user_policy(
        profile,
        current,
        password_axis=password_axis,
        key_axis=key_axis,
    )
    _print_user_plan(username, plan)
    if not confirm(TXT_SECURITY_WIZARD_PREPARE_CONFIRM):
        return None

    if profile_uses_key(profile):
        _ensure_key(username)
    if profile_uses_password(profile):
        _prepare_password_totp(username)
    else:
        _prepare_key_only(username)

    candidate = candidate_config(username, plan.policy)
    cls()
    _print_user_plan(username, plan)
    print()
    print(TXT_SECURITY_WIZARD_SSHD_PREVIEW)
    print(candidate or TXT_USER_ACCESS_PREVIEW_INHERIT)
    print()
    if not confirm(TXT_SECURITY_WIZARD_APPLY_CONFIRM):
        return None

    save_user_policy(username, plan.policy)
    with runtime_operation("ssh.security-wizard.user.apply"):
        result = apply_policy(
            username,
            plan.policy,
            acknowledge=lambda token, expires: _wait_ack(
                username,
                token,
                expires,
                profile=profile,
                path=UserAccessPolicyPaths().pending_ack,
            ),
        )

    if result.status == "ROLLED_BACK":
        raise SecurityWizardError(
            TXT_SECURITY_WIZARD_ROLLED_BACK.format(
                backup=result.backup,
            )
        )

    state = _admin_state(username)
    assessment = assess_profile(
        state,
        managed_totp_required=managed_user_enabled(username),
    )
    if assessment.profile != profile or not assessment.matches:
        raise SecurityWizardError(
            TXT_SECURITY_WIZARD_FINAL_MISMATCH.format(
                profile=_profile_label(assessment.profile)
            )
        )
    return onSelReturn().okRet(
        TXT_SECURITY_WIZARD_DONE_PLUS
        if assessment.hardened
        else TXT_SECURITY_WIZARD_DONE
    )


def _configure_root():
    state = _admin_state("root")
    assessment = assess_profile(
        state,
        managed_totp_required=managed_user_enabled("root"),
    )
    if assessment.profile == PROFILE_KEY_ONLY and assessment.matches:
        if assessment.hardened:
            return onSelReturn().okRet(
                TXT_SECURITY_WIZARD_ALREADY_OK_PLUS
            )
        if not confirm(TXT_SECURITY_WIZARD_ADD_CIDR):
            return onSelReturn().okRet(
                TXT_SECURITY_WIZARD_ALREADY_OK
            )
        add_cidr = True
    else:
        add_cidr = confirm(TXT_SECURITY_WIZARD_ADD_CIDR)

    _ensure_key("root")
    pwd_state = password_state("root")
    if (
        pwd_state.has_password is True
        and pwd_state.locked is not True
    ):
        if not fallback_admins():
            raise SecurityWizardError(TXT_USER_PWD_ROOT_FALLBACK)
        if not confirm(TXT_SECURITY_WIZARD_ROOT_LOCK):
            raise SecurityWizardError(TXT_SECURITY_WIZARD_CANCELLED)
        error = sshMng.lockSystemUserPwd("root")
        if error:
            raise SecurityWizardError(str(error))

    if not add_cidr:
        return onSelReturn().okRet(TXT_SECURITY_WIZARD_DONE)

    current = load_root_policy()
    current_axis = AccessAxisPolicy(
        MODE_CIDR if current.enabled else MODE_ANY,
        current.source_lists,
        current.sources,
    )
    axis = _edit_cidr_axis(
        TXT_SECURITY_WIZARD_AXIS_ROOT,
        current_axis,
    )
    if axis is None:
        return None
    policy = RootSshPolicy(
        True,
        axis.source_lists,
        axis.sources,
    )
    resolve_root_sources(policy)

    cls()
    print(TXT_SECURITY_WIZARD_PREVIEW_TITLE)
    print(TXT_SECURITY_WIZARD_PREVIEW_USER.format(user="root"))
    print(TXT_SECURITY_WIZARD_PREVIEW_PROFILE.format(
        profile=_profile_label(PROFILE_KEY_ONLY)
    ))
    print(TXT_SECURITY_WIZARD_PREVIEW_KEY.format(
        mode="CIDR",
        sources=", ".join(resolve_root_sources(policy)),
    ))
    print(TXT_SECURITY_WIZARD_PREVIEW_RESULT.format(result="OK+"))
    print()
    print(TXT_SECURITY_WIZARD_SSHD_PREVIEW)
    print(render_root_sshd(policy))
    print()
    if not confirm(TXT_SECURITY_WIZARD_APPLY_CONFIRM):
        return None

    save_root_policy(policy)
    with runtime_operation("ssh.security-wizard.root.apply"):
        result = apply_root_policy(
            policy,
            acknowledge=lambda token, expires: _wait_ack(
                "root",
                token,
                expires,
                profile=PROFILE_KEY_ONLY,
                path=SshSecurityPaths().pending_ack,
            ),
        )
    if result.status == "ROLLED_BACK":
        raise SecurityWizardError(
            TXT_SECURITY_WIZARD_ROLLED_BACK.format(
                backup=result.backup,
            )
        )
    return onSelReturn().okRet(TXT_SECURITY_WIZARD_DONE_PLUS)


def configure_security_profile(username: str, profile: str):
    """Run one preselected profile through the same guarded wizard path."""
    try:
        if username == "root":
            if profile != PROFILE_KEY_ONLY:
                raise SecurityWizardError(
                    TXT_SECURITY_WIZARD_ROOT_PROFILE_NOTE
                )
            return _configure_root()
        return _configure_user(username, profile)
    except (
        SecurityWizardError,
        TotpManagerError,
        UserAccessPolicyError,
        RootSshPolicyError,
        OSError,
        ValueError,
    ) as exc:
        return TXT_SECURITY_WIZARD_ERROR.format(error=exc)


def run_security_wizard(item=None):
    del item
    username = _select_account()
    if username is None:
        return None
    profile = _select_profile(username)
    if profile is None:
        return None
    return configure_security_profile(username, profile)
