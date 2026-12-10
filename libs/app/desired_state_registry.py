"""Production Desired-State capability registry for SysApps."""
from __future__ import annotations

from libs.JBLibs.desired_state import HandlerRegistry

from libs.app.identity_user_handler import IdentityUserHandler
from libs.app.menus.app_30_ssh.user_access_policy import UserAccessPolicyPaths


def build_registry(
    *,
    identity_acknowledge=None,
    identity_access_paths: UserAccessPolicyPaths = UserAccessPolicyPaths(),
) -> HandlerRegistry:
    registry = HandlerRegistry()
    registry.register(
        IdentityUserHandler(
            acknowledge=identity_acknowledge,
            access_paths=identity_access_paths,
        )
    )
    return registry
