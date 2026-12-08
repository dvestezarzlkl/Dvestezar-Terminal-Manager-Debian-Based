"""Pure presentation/risk summary for SSH administrator audits.

This module contains no terminal UI and no Hub/database access so the same
classification can be used by the local menu and by headless Hub collectors.
"""
from __future__ import annotations

from dataclasses import dataclass

from libs.JBLibs.ssh_security import AdminAccountState


@dataclass(frozen=True)
class AdminSecuritySummary:
    username: str
    role: str
    authorized_keys: int
    password_state: str
    totp_state: str
    pubkey_auth: str
    password_auth: str
    kbd_interactive_auth: str
    authentication_methods: str
    permit_root_login: str
    sudo_nopasswd: bool
    risk: str
    risk_reason: str

    @property
    def auth_compact(self) -> str:
        value = (
            f"K:{_yn_short(self.pubkey_auth)} "
            f"P:{_yn_short(self.password_auth)} "
            f"I:{_yn_short(self.kbd_interactive_auth)} "
            f"M:{self.authentication_methods or '?'}"
        )
        if self.permit_root_login:
            value += f" R:{_root_short(self.permit_root_login)}"
        return value


def _yn(value: str) -> str:
    value = str(value or "").strip().lower()
    if value == "yes":
        return "yes"
    if value == "no":
        return "no"
    return "unknown"


def _yn_short(value: str) -> str:
    return {"yes": "Y", "no": "N"}.get(_yn(value), "?")


def _root_short(value: str) -> str:
    normalized = str(value or "").strip().lower()
    aliases = {
        "without-password": "key",
        "prohibit-password": "key",
        "forced-commands-only": "cmd",
        "yes": "yes",
        "no": "no",
    }
    return aliases.get(normalized, normalized or "?")


def password_label(state) -> str:
    if state.locked is True:
        return "LOCK"
    if state.has_password is True:
        return "SET"
    if state.has_password is False:
        return "NONE"
    return "N/A"


def totp_label(state, required: bool | None = None) -> str:
    if not state.package_installed or not state.pam_module_installed:
        return "OFF"
    if not state.user_secret_present:
        return "NONE"
    if not state.user_secret_safe:
        return "UNSAFE"
    if not state.pam_sshd_enabled:
        return "PAMOFF"
    if required is True:
        return "ON"
    return "READY"


def _effective_totp_required(
    state: AdminAccountState,
    *,
    managed_required: bool | None = None,
) -> bool:
    cfg = state.effective_ssh
    if cfg is None or _yn(getattr(cfg, "use_pam", "")) != "yes":
        return False
    return managed_required is True or bool(
        getattr(state.totp, "pam_sshd_required", False)
    )


def role_label(state: AdminAccountState) -> str:
    if state.uid0:
        return "UID0"
    if state.effective_sudo is True or state.sudo_group:
        return "SUDO"
    return "ADMIN"


def _risk(
    state: AdminAccountState,
    *,
    totp_required: bool | None = None,
) -> tuple[str, str]:
    cfg = state.effective_ssh
    if cfg is None:
        return "UNK", "effective sshd state unavailable"

    pubkey = _yn(cfg.pubkey_authentication)
    password = _yn(cfg.password_authentication)
    methods = str(cfg.authentication_methods or "").strip().lower()
    root_login = str(cfg.permit_root_login or "").strip().lower()
    has_live_password = (
        state.password.has_password is True and state.password.locked is not True
    )
    effective_totp_required = _effective_totp_required(
        state,
        managed_required=totp_required,
    )
    totp_on = totp_label(state.totp, effective_totp_required) == "ON"

    if state.uid0:
        if state.authorized_keys < 1:
            return "CRIT", "UID0 account has no authorized key"
        if pubkey != "yes":
            return "CRIT", "UID0 public-key authentication is not effective"
        if root_login == "yes" and password == "yes" and has_live_password:
            if not totp_on:
                return "CRIT", "root password login is effectively available"
            return "WARN", "root password path is protected by required TOTP"
        if root_login not in {"no", "without-password", "prohibit-password"}:
            return "WARN", f"root login mode is {root_login or 'unknown'}"
        if password == "yes":
            return "WARN", "root PasswordAuthentication is enabled"
        if methods in {"", "any"}:
            return "WARN", "root AuthenticationMethods is not constrained"
        return "OK", ""

    is_sudo = state.effective_sudo is True or state.sudo_group
    if "keyboard-interactive" in methods and not totp_on:
        return (
            "WARN",
            "AuthenticationMethods requires keyboard-interactive but managed TOTP is not required for this account",
        )
    if is_sudo and password == "yes" and has_live_password:
        if totp_on:
            if state.authorized_keys < 1:
                return (
                    "WARN",
                    "sudo account uses required TOTP but has no authorized SSH key",
                )
            return "WARN", "sudo password path is protected by required TOTP"
        if state.authorized_keys < 1:
            return "CRIT", "sudo account is effectively password-only over SSH"
        return "WARN", "sudo account can authenticate by password"
    if is_sudo and state.authorized_keys < 1:
        return "WARN", "sudo account has no authorized SSH key"
    if is_sudo and state.sudo_nopasswd_managed:
        return "WARN", "sudo NOPASSWD is enabled"
    if pubkey != "yes" and state.authorized_keys > 0:
        return "WARN", "authorized key exists but PubkeyAuthentication is not effective"
    return "OK", ""


def summarize_account(
    state: AdminAccountState,
    *,
    totp_required: bool | None = None,
) -> AdminSecuritySummary:
    cfg = state.effective_ssh
    effective_totp_required = _effective_totp_required(
        state,
        managed_required=totp_required,
    )
    risk, reason = _risk(state, totp_required=totp_required)
    return AdminSecuritySummary(
        username=state.username,
        role=role_label(state),
        authorized_keys=state.authorized_keys,
        password_state=password_label(state.password),
        totp_state=totp_label(state.totp, effective_totp_required),
        pubkey_auth=_yn(cfg.pubkey_authentication) if cfg else "unknown",
        password_auth=_yn(cfg.password_authentication) if cfg else "unknown",
        kbd_interactive_auth=_yn(cfg.kbd_interactive_authentication) if cfg else "unknown",
        authentication_methods=(
            str(cfg.authentication_methods or "").strip() if cfg else ""
        ),
        permit_root_login=(
            str(cfg.permit_root_login or "").strip() if cfg and state.uid0 else ""
        ),
        sudo_nopasswd=bool(state.sudo_nopasswd_managed),
        risk=risk,
        risk_reason=reason,
    )


def summarize_accounts(
    states: tuple[AdminAccountState, ...] | list[AdminAccountState],
    *,
    totp_required_users: set[str] | frozenset[str] | None = None,
) -> tuple[AdminSecuritySummary, ...]:
    required = totp_required_users or set()
    return tuple(
        summarize_account(
            state,
            totp_required=state.username in required,
        )
        for state in states
    )
