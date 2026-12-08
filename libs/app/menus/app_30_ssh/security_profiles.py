"""SSH administrator security profiles shared by audit and the setup wizard."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_network

from libs.JBLibs.ssh_security import (
    AdminAccountState,
    SshEffectiveConfig,
    sshd_effective,
)

from .totp_manager import legacy_password_totp_required
from .security_policy import (
    RootSshPolicyError,
    load_policy as load_root_policy,
    resolve_sources as resolve_root_sources,
    validate_effective as validate_root_effective,
)
from .user_access_policy import (
    MODE_CIDR,
    UserAccessPolicyError,
    live_status as user_policy_live_status,
    load_policy as load_user_policy,
    resolve_axis_sources as resolve_user_axis_sources,
)


PROFILE_PASSWORD_TOTP = "password_totp"
PROFILE_KEY_ONLY = "key_only"
PROFILE_PASSWORD_TOTP_OR_KEY = "password_totp_or_key"
PROFILE_KEY_TOTP = "key_totp"

PROFILE_LABELS = {
    PROFILE_PASSWORD_TOTP: "PASSWORD + TOTP",
    PROFILE_KEY_ONLY: "KEY ONLY",
    PROFILE_PASSWORD_TOTP_OR_KEY: "PASSWORD + TOTP OR KEY",
    PROFILE_KEY_TOTP: "KEY + TOTP (legacy)",
}


@dataclass(frozen=True)
class SecurityProfileAssessment:
    profile: str
    matches: bool
    hardened: bool
    password_cidr: bool
    key_cidr: bool
    password_totp_path: bool
    key_path: bool
    reason: str = ""


def _yes(value: str) -> bool:
    return str(value or "").strip().lower() == "yes"


def _method_name(value: str) -> str:
    return str(value or "").split(":", 1)[0].strip().lower()


def authentication_path_allowed(methods: str, method: str) -> bool:
    """True when AuthenticationMethods allows this method as a complete path."""
    value = str(methods or "").strip().lower()
    target = _method_name(method)
    if value in {"", "any"}:
        return True
    for alternative in value.split():
        chain = tuple(
            _method_name(item)
            for item in alternative.split(",")
            if item.strip()
        )
        if chain == (target,):
            return True
    return False


def authentication_chain_allowed(
    methods: str,
    chain: tuple[str, ...],
) -> bool:
    value = str(methods or "").strip().lower()
    target = tuple(_method_name(item) for item in chain)
    if not value or value == "any":
        return False
    for alternative in value.split():
        current = tuple(
            _method_name(item)
            for item in alternative.split(",")
            if item.strip()
        )
        if current == target:
            return True
    return False


def _effective_totp_required_for_config(
    state: AdminAccountState,
    cfg: SshEffectiveConfig | None,
    *,
    managed_required: bool = False,
) -> bool:
    totp = state.totp
    if cfg is None or not _yes(getattr(cfg, "use_pam", "")):
        return False
    if not (
        totp.package_installed
        and totp.pam_module_installed
        and totp.pam_sshd_enabled
        and totp.user_secret_present
        and totp.user_secret_safe
    ):
        return False
    return managed_required or legacy_password_totp_required()


def effective_totp_required(
    state: AdminAccountState,
    *,
    managed_required: bool = False,
) -> bool:
    return _effective_totp_required_for_config(
        state,
        state.effective_ssh,
        managed_required=managed_required,
    )


def _probe_network_address(network: str) -> str:
    return str(ip_network(network, strict=False).network_address)


def _source_aware_configs(
    state: AdminAccountState,
    *,
    password_cidr: bool,
    key_cidr: bool,
) -> tuple[SshEffectiveConfig | None, SshEffectiveConfig | None]:
    """Return effective configs from allowed sources for managed CIDR axes.

    The default AdminAccountState is intentionally probed from localhost. That
    is useful raw evidence, but it is outside a managed CIDR allowlist and must
    not be used to decide whether the allowed authentication path exists.
    """
    password_cfg = state.effective_ssh
    key_cfg = state.effective_ssh
    if not password_cidr and not key_cidr:
        return password_cfg, key_cfg

    if state.username == "root":
        if not key_cidr:
            return password_cfg, key_cfg
        try:
            policy = load_root_policy()
            sources = resolve_root_sources(policy)
            if not policy.enabled or not sources:
                return password_cfg, None
            validate_root_effective(policy)
            key_cfg = sshd_effective(
                "root",
                address=_probe_network_address(sources[0]),
            )
        except RootSshPolicyError:
            key_cfg = None
        return password_cfg, key_cfg

    try:
        policy = load_user_policy(state.username)
        if user_policy_live_status(state.username, policy) != "effective":
            return (
                None if password_cidr else password_cfg,
                None if key_cidr else key_cfg,
            )
        if password_cidr and policy.password.mode == MODE_CIDR:
            sources = resolve_user_axis_sources(policy.password)
            password_cfg = (
                sshd_effective(
                    state.username,
                    address=_probe_network_address(sources[0]),
                )
                if sources else None
            )
        if key_cidr and policy.public_key.mode == MODE_CIDR:
            sources = resolve_user_axis_sources(policy.public_key)
            key_cfg = (
                sshd_effective(
                    state.username,
                    address=_probe_network_address(sources[0]),
                )
                if sources else None
            )
    except UserAccessPolicyError:
        if password_cidr:
            password_cfg = None
        if key_cidr:
            key_cfg = None
    return password_cfg, key_cfg


def source_restrictions(username: str) -> tuple[bool, bool]:
    """Return verified managed CIDR restriction for (password, key) paths."""
    if username == "root":
        try:
            policy = load_root_policy()
            sources = resolve_root_sources(policy)
            if not policy.enabled or not sources:
                return False, False
            validate_root_effective(policy)
            return False, True
        except RootSshPolicyError:
            return False, False

    try:
        policy = load_user_policy(username)
        if user_policy_live_status(username, policy) != "effective":
            return False, False
        return (
            policy.password.mode == MODE_CIDR,
            policy.public_key.mode == MODE_CIDR,
        )
    except UserAccessPolicyError:
        return False, False


def assess_profile(
    state: AdminAccountState,
    *,
    managed_totp_required: bool = False,
    password_cidr: bool | None = None,
    key_cidr: bool | None = None,
) -> SecurityProfileAssessment:
    cfg = state.effective_ssh
    if cfg is None:
        return SecurityProfileAssessment(
            "",
            False,
            False,
            False,
            False,
            False,
            False,
            "effective sshd state unavailable",
        )

    if password_cidr is None or key_cidr is None:
        detected_pwd_cidr, detected_key_cidr = source_restrictions(state.username)
        if password_cidr is None:
            password_cidr = detected_pwd_cidr
        if key_cidr is None:
            key_cidr = detected_key_cidr

    password_cfg, key_cfg = _source_aware_configs(
        state,
        password_cidr=bool(password_cidr),
        key_cidr=bool(key_cidr),
    )

    has_live_password = (
        state.password.has_password is True
        and state.password.locked is not True
    )
    password_totp_on = _effective_totp_required_for_config(
        state,
        password_cfg,
        managed_required=managed_totp_required,
    )
    key_totp_on = _effective_totp_required_for_config(
        state,
        key_cfg,
        managed_required=managed_totp_required,
    )
    password_interactive = bool(
        password_cfg is not None
        and _yes(password_cfg.kbd_interactive_authentication)
    )
    key_interactive = bool(
        key_cfg is not None
        and _yes(key_cfg.kbd_interactive_authentication)
    )
    pubkey = bool(
        state.authorized_keys > 0
        and key_cfg is not None
        and _yes(key_cfg.pubkey_authentication)
    )
    password_methods = (
        str(password_cfg.authentication_methods or "")
        if password_cfg is not None else ""
    )
    key_methods = (
        str(key_cfg.authentication_methods or "")
        if key_cfg is not None else ""
    )

    password_totp_path = (
        has_live_password
        and password_totp_on
        and password_interactive
        and authentication_path_allowed(
            password_methods,
            "keyboard-interactive",
        )
    )
    key_path = (
        pubkey
        and authentication_path_allowed(key_methods, "publickey")
    )
    key_totp_path = (
        pubkey
        and key_totp_on
        and key_interactive
        and authentication_chain_allowed(
            key_methods,
            ("publickey", "keyboard-interactive"),
        )
    )

    if key_totp_path and not password_totp_path and not key_path:
        profile = PROFILE_KEY_TOTP
        matches = True
        hardened = bool(key_cidr)
    elif password_totp_path and key_path:
        profile = PROFILE_PASSWORD_TOTP_OR_KEY
        matches = True
        hardened = bool(password_cidr and key_cidr)
    elif password_totp_path:
        profile = PROFILE_PASSWORD_TOTP
        matches = True
        hardened = bool(password_cidr)
    elif key_path:
        profile = PROFILE_KEY_ONLY
        matches = (
            state.password.locked is True
            or state.password.has_password is False
        )
        hardened = bool(key_cidr)
    else:
        return SecurityProfileAssessment(
            "",
            False,
            False,
            bool(password_cidr),
            bool(key_cidr),
            password_totp_path,
            key_path or key_totp_path,
            "no supported secure SSH authentication profile is effective",
        )

    return SecurityProfileAssessment(
        profile,
        matches,
        bool(matches and hardened),
        bool(password_cidr),
        bool(key_cidr),
        password_totp_path,
        key_path,
        "",
    )


def matches_profile(
    state: AdminAccountState,
    profile: str,
    *,
    managed_totp_required: bool = False,
) -> SecurityProfileAssessment:
    current = assess_profile(
        state,
        managed_totp_required=managed_totp_required,
    )
    if current.profile != profile:
        return SecurityProfileAssessment(
            current.profile,
            False,
            False,
            current.password_cidr,
            current.key_cidr,
            current.password_totp_path,
            current.key_path,
            f"current profile is {PROFILE_LABELS.get(current.profile, current.profile or 'unknown')}",
        )
    return current
