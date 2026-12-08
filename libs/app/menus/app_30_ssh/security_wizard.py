"""Pure planning helpers for the interactive SSH security wizard."""
from __future__ import annotations

from dataclasses import dataclass

from .security_profiles import (
    PROFILE_KEY_ONLY,
    PROFILE_PASSWORD_TOTP,
    PROFILE_PASSWORD_TOTP_OR_KEY,
    PROFILE_LABELS,
)
from .user_access_policy import (
    MODE_ANY,
    MODE_CIDR,
    MODE_OFF,
    AccessAxisPolicy,
    UserAccessPolicy,
)


class SecurityWizardPlanError(ValueError):
    pass


@dataclass(frozen=True)
class WizardPolicyPlan:
    profile: str
    policy: UserAccessPolicy

    @property
    def label(self) -> str:
        return PROFILE_LABELS.get(self.profile, self.profile)


def profile_uses_password(profile: str) -> bool:
    return profile in {
        PROFILE_PASSWORD_TOTP,
        PROFILE_PASSWORD_TOTP_OR_KEY,
    }


def profile_uses_key(profile: str) -> bool:
    return profile in {
        PROFILE_KEY_ONLY,
        PROFILE_PASSWORD_TOTP_OR_KEY,
    }


def _active_axis(
    current: AccessAxisPolicy,
    override: AccessAxisPolicy | None,
) -> AccessAxisPolicy:
    axis = override if override is not None else current
    if axis.mode == MODE_CIDR:
        return axis
    if axis.mode == MODE_ANY:
        return axis
    return AccessAxisPolicy(
        MODE_ANY,
        axis.source_lists,
        axis.sources,
    )


def _disabled_axis(current: AccessAxisPolicy) -> AccessAxisPolicy:
    return AccessAxisPolicy(
        MODE_OFF,
        current.source_lists,
        current.sources,
    )


def build_user_policy(
    profile: str,
    current: UserAccessPolicy,
    *,
    password_axis: AccessAxisPolicy | None = None,
    key_axis: AccessAxisPolicy | None = None,
) -> WizardPolicyPlan:
    if profile not in PROFILE_LABELS:
        raise SecurityWizardPlanError(
            f"Unsupported SSH security profile: {profile}"
        )

    if profile_uses_password(profile):
        password = _active_axis(current.password, password_axis)
    else:
        password = _disabled_axis(current.password)

    if profile_uses_key(profile):
        public_key = _active_axis(current.public_key, key_axis)
    else:
        public_key = _disabled_axis(current.public_key)

    return WizardPolicyPlan(
        profile,
        UserAccessPolicy(
            password=password,
            public_key=public_key,
            password_totp=profile_uses_password(profile),
        ),
    )


def profile_is_cidr_hardened(plan: WizardPolicyPlan) -> bool:
    pwd_ok = (
        not profile_uses_password(plan.profile)
        or plan.policy.password.mode == MODE_CIDR
    )
    key_ok = (
        not profile_uses_key(plan.profile)
        or plan.policy.public_key.mode == MODE_CIDR
    )
    return pwd_ok and key_ok
