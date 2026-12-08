"""SSH administrator security profiles shared by audit and the setup wizard."""
from __future__ import annotations

from dataclasses import dataclass

from libs.JBLibs.ssh_security import AdminAccountState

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
)


PROFILE_PASSWORD_TOTP = "password_totp"
PROFILE_KEY_ONLY = "key_only"
PROFILE_PASSWORD_TOTP_OR_KEY = "password_totp_or_key"

PROFILE_LABELS = {
    PROFILE_PASSWORD_TOTP: "PASSWORD + TOTP",
    PROFILE_KEY_ONLY: "KEY ONLY",
    PROFILE_PASSWORD_TOTP_OR_KEY: "PASSWORD + TOTP OR KEY",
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


def effective_totp_required(
    state: AdminAccountState,
    *,
    managed_required: bool = False,
) -> bool:
    cfg = state.effective_ssh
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
    return managed_required or bool(getattr(totp, "pam_sshd_required", False))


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

    has_live_password = (
        state.password.has_password is True
        and state.password.locked is not True
    )
    totp_on = effective_totp_required(
        state,
        managed_required=managed_totp_required,
    )
    interactive = _yes(cfg.kbd_interactive_authentication)
    password_totp_path = has_live_password and totp_on and interactive
    key_path = state.authorized_keys > 0 and _yes(cfg.pubkey_authentication)

    if password_totp_path and key_path:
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
            key_path,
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
