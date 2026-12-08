"""Read-only effective SSH administrator inventory for SysApps Hub.

Exports audit metadata only. TOTP READY means prepared; ON means enforced for
that account. Secrets, key material and source allowlists never leave the host.
"""
from __future__ import annotations

from libs.JBLibs.ssh_security import inspect_admin_accounts
from libs.app.hub.models import (
    HubContext,
    HubProviderSnapshot,
    HubSshSecurityAccount,
)
from libs.app.menus.app_30_ssh.security_profiles import (
    assess_profile,
    effective_totp_required,
)
from libs.app.menus.app_30_ssh.security_summary import summarize_account
from libs.app.menus.app_30_ssh.totp_manager import managed_user_enabled


HUB_PROVIDER_KEY = "ssh_security_accounts"
DATASET = "ssh_security_accounts"
MIN_SCHEMA_VERSION = 11


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    del context
    items = []
    for state in inspect_admin_accounts():
        managed_totp = managed_user_enabled(state.username)
        profile = assess_profile(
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
            source_restricted=profile.hardened,
            profile_secure=profile.matches,
        )
        items.append(HubSshSecurityAccount(
            username=summary.username,
            role=summary.role,
            authorized_keys=summary.authorized_keys,
            password_state=summary.password_state,
            totp_state=summary.totp_state,
            pubkey_auth=summary.pubkey_auth,
            password_auth=summary.password_auth,
            kbd_interactive_auth=summary.kbd_interactive_auth,
            authentication_methods=summary.authentication_methods,
            permit_root_login=summary.permit_root_login,
            sudo_nopasswd=summary.sudo_nopasswd,
            risk=summary.risk,
            risk_reason=summary.risk_reason,
        ))
    return HubProviderSnapshot(
        source_key=HUB_PROVIDER_KEY,
        dataset=DATASET,
        items=tuple(items),
        min_schema_version=MIN_SCHEMA_VERSION,
    )
