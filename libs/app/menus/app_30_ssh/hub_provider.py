"""Read-only SysApps Hub health collector for SSH administrator security."""
from __future__ import annotations

from libs.JBLibs.ssh_security import inspect_admin_accounts
from libs.app.hub.models import HubContext, HubProviderSnapshot, HubService
from .security_policy import (
    RootSshPolicyError, fallback_admins, load_policy, validate_effective,
)


HUB_PROVIDER_KEY = "ssh_security"


def inspect_ssh_security_health() -> str:
    """Return coarse health only; never publish accounts, addresses or secrets."""
    try:
        accounts = inspect_admin_accounts()
        root = next((item for item in accounts if item.username == "root"), None)
        if root is None or root.authorized_keys < 1:
            return "critical"
        if not fallback_admins():
            return "critical"
        policy = load_policy()
        if not policy.enabled:
            return "warning"
        try:
            validate_effective(policy)
        except RootSshPolicyError:
            return "critical"
        return "ok"
    except (OSError, RuntimeError, ValueError):
        return "unknown"


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    return HubProviderSnapshot(
        source_key=HUB_PROVIDER_KEY,
        dataset="service",
        items=(
            HubService(
                service_key=HUB_PROVIDER_KEY,
                detected=True,
                status=inspect_ssh_security_health(),
                version="audit-v1",
            ),
        ),
    )
