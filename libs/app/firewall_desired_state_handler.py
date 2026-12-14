"""Guarded Desired-State bridge for the existing Firewall Manager.

The capability never transports firewall rules. Firewall Manager remains the
single owner of host-local firewall.json, cached central policy, composition,
compiler and guarded UFW mutation. Desired-State carries only the exact
semantic hash of the already materialized effective policy to apply.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any, Callable, Mapping

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)

from libs.app import cfg as app_cfg
from libs.app.menus.app_40_firewall.apply import (
    ApplyPaths,
    FirewallApplyError,
    FirewallApplyInspection,
    apply_local_config,
    inspect_local_config,
    restore_apply_backup,
)
from libs.app.menus.app_40_firewall.central_policy import (
    load_central_policy_update,
)
from libs.app.menus.app_40_firewall.composition import (
    FirewallCompositionError,
    compose_firewall_policy,
)
from libs.app.menus.app_40_firewall.config import (
    FirewallConfig,
    FirewallConfigError,
    load_config,
)
from libs.app.menus.app_40_firewall.effective_config import (
    resolve_local_firewall_config,
)
from libs.app.menus.app_40_firewall.policy import FirewallPolicyError


CAPABILITY = "firewall.policy"
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


class FirewallDesiredStateError(RuntimeError):
    pass


@dataclass(frozen=True)
class FirewallRuntimeState:
    policy_hash: str
    service_status: str
    before4_hash: str
    before6_hash: str
    ipv4_managed_hash: str
    ipv6_managed_hash: str


@dataclass(frozen=True)
class _FirewallSnapshot:
    state: FirewallRuntimeState
    config: FirewallConfig
    touched_ipv4: bool
    touched_ipv6: bool


@dataclass(frozen=True)
class _AppliedTransaction:
    backup_dir: str
    touched_ipv4: bool
    touched_ipv6: bool


Acknowledge = Callable[[str, float], bool]


def _params(operation: Operation) -> str:
    if operation.capability != CAPABILITY:
        raise FirewallDesiredStateError("firewall handler capability mismatch.")
    if operation.action != "ensure":
        raise FirewallDesiredStateError(
            "firewall.policy supports only action='ensure'."
        )
    if operation.subject != "local":
        raise FirewallDesiredStateError(
            "firewall.policy subject must be exactly 'local'."
        )
    if not isinstance(operation.params, Mapping):
        raise FirewallDesiredStateError("firewall.policy params must be an object.")
    if set(operation.params) != {"expected_policy_hash"}:
        raise FirewallDesiredStateError(
            "firewall.policy requires only expected_policy_hash."
        )
    value = operation.params["expected_policy_hash"]
    if not isinstance(value, str) or _HASH_RE.fullmatch(value) is None:
        raise FirewallDesiredStateError(
            "expected_policy_hash must be a lowercase SHA-256 hex string."
        )
    return value


def _machine_id() -> str:
    return str(
        getattr(getattr(app_cfg, "machineInfo", None), "machine_id", "")
        or ""
    )


def _effective_config() -> FirewallConfig:
    try:
        local = resolve_local_firewall_config(load_config())
        central = load_central_policy_update()
        composed = compose_firewall_policy(
            local,
            central,
            machine_id=_machine_id(),
        )
        return composed.config
    except (
        OSError,
        FirewallConfigError,
        FirewallCompositionError,
    ) as exc:
        raise FirewallDesiredStateError(
            f"Cannot materialize firewall desired state: {type(exc).__name__}"
        ) from exc


def _policy_hash(inspection: FirewallApplyInspection) -> str:
    ipv6 = (
        inspection.plan.ipv6.desired_hash
        if inspection.plan.ipv6 is not None
        else ""
    )
    payload = (
        "sysapps-firewall-policy-v1\0"
        + inspection.plan.ipv4.desired_hash
        + "\0"
        + ipv6
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def _runtime_state(
    config: FirewallConfig,
    *,
    paths: ApplyPaths,
) -> tuple[FirewallRuntimeState, FirewallApplyInspection]:
    try:
        inspection = inspect_local_config(config, paths=paths)
    except (
        OSError,
        FirewallApplyError,
        FirewallPolicyError,
    ) as exc:
        raise FirewallDesiredStateError(
            f"Cannot inspect firewall runtime state: {type(exc).__name__}"
        ) from exc

    plan = inspection.plan
    state = FirewallRuntimeState(
        policy_hash=_policy_hash(inspection),
        service_status=inspection.service_status,
        before4_hash=inspection.before4_hash,
        before6_hash=inspection.before6_hash,
        ipv4_managed_hash=plan.ipv4.current_hash,
        ipv6_managed_hash=(
            plan.ipv6.current_hash if plan.ipv6 is not None else ""
        ),
    )
    return state, inspection


def _desired_state(
    state: FirewallRuntimeState,
    inspection: FirewallApplyInspection,
) -> FirewallRuntimeState:
    plan = inspection.plan
    desired4_content_hash = hashlib.sha256(
        plan.ipv4.content.encode("utf-8")
    ).hexdigest()
    if plan.ipv6 is not None:
        desired6_content_hash = hashlib.sha256(
            plan.ipv6.content.encode("utf-8")
        ).hexdigest()
        desired6_managed_hash = plan.ipv6.desired_hash
    else:
        desired6_content_hash = state.before6_hash
        desired6_managed_hash = state.ipv6_managed_hash

    return FirewallRuntimeState(
        policy_hash=state.policy_hash,
        service_status="active",
        before4_hash=desired4_content_hash,
        before6_hash=desired6_content_hash,
        ipv4_managed_hash=plan.ipv4.desired_hash,
        ipv6_managed_hash=desired6_managed_hash,
    )


class FirewallPolicyHandler:
    capability = CAPABILITY

    def __init__(
        self,
        *,
        acknowledge: Acknowledge | None = None,
        paths: ApplyPaths = ApplyPaths(),
    ) -> None:
        self._acknowledge = acknowledge
        self._paths = paths
        self._transactions: dict[tuple[str, str], _AppliedTransaction] = {}

    def _inspect(
        self,
        operation: Operation,
    ) -> tuple[
        FirewallRuntimeState,
        FirewallRuntimeState,
        FirewallApplyInspection,
        FirewallConfig,
    ]:
        expected = _params(operation)
        config = _effective_config()
        current, inspection = _runtime_state(config, paths=self._paths)
        if current.policy_hash != expected:
            raise FirewallDesiredStateError(
                "Current composed firewall desired state does not match "
                "expected_policy_hash."
            )
        desired = _desired_state(current, inspection)
        return current, desired, inspection, config

    def plan(
        self,
        operation: Operation,
        *,
        context: PlanContext,
        resources: ResourceStore,
    ) -> tuple[Change, ...]:
        del context, resources
        current, desired, inspection, _ = self._inspect(operation)
        fields: list[str] = []
        if current.service_status != "active":
            fields.append("activation")
        if inspection.plan.ipv4.changed:
            fields.append("ipv4")
        if inspection.plan.ipv6 is not None and inspection.plan.ipv6.changed:
            fields.append("ipv6")
        changed = bool(fields)
        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                before=current,
                after=desired,
                risk=ChangeRisk.GUARDED,
                reason=(
                    "firewall policy drift: " + ", ".join(fields)
                    if changed
                    else "firewall policy already matches desired state"
                ),
                changed=changed,
            ),
        )

    def snapshot(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> _FirewallSnapshot:
        del change, context, resources
        current, _, inspection, config = self._inspect(operation)
        return _FirewallSnapshot(
            state=current,
            config=config,
            touched_ipv4=inspection.plan.ipv4.changed,
            touched_ipv6=bool(
                inspection.plan.ipv6 is not None
                and inspection.plan.ipv6.changed
            ),
        )

    def precondition(
        self,
        operation: Operation,
        change: Change,
        snapshot: _FirewallSnapshot,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        del operation, context, resources
        return (
            isinstance(snapshot, _FirewallSnapshot)
            and snapshot.state == change.before
        )

    def apply(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        del resources
        if self._acknowledge is None:
            raise FirewallDesiredStateError(
                "firewall.policy Apply is available only through an explicitly "
                "wired local guarded acknowledgement workflow."
            )

        current, desired, inspection, config = self._inspect(operation)
        if current != change.before or desired != change.after:
            raise FirewallDesiredStateError(
                "Firewall desired/runtime state changed after precondition."
            )

        try:
            result = apply_local_config(
                config,
                acknowledge=self._acknowledge,
                paths=self._paths,
            )
        except (OSError, FirewallApplyError, FirewallPolicyError) as exc:
            raise FirewallDesiredStateError(
                f"Guarded firewall Apply failed: {type(exc).__name__}"
            ) from exc

        if result.status == "ROLLED_BACK":
            raise FirewallDesiredStateError(
                "Guarded firewall Apply was rolled back."
            )
        if result.status not in {"APPLIED", "NO_CHANGE"}:
            raise FirewallDesiredStateError(
                "Guarded firewall Apply returned an unsupported status."
            )
        if result.status == "APPLIED":
            if not result.backup_dir:
                raise FirewallDesiredStateError(
                    "Guarded firewall Apply did not return its rollback backup."
                )
            self._transactions[(context.run_id, operation.operation_id)] = (
                _AppliedTransaction(
                    backup_dir=result.backup_dir,
                    touched_ipv4=inspection.plan.ipv4.changed,
                    touched_ipv6=bool(
                        inspection.plan.ipv6 is not None
                        and inspection.plan.ipv6.changed
                    ),
                )
            )

    def verify(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        del context, resources
        try:
            current, desired, _, _ = self._inspect(operation)
        except FirewallDesiredStateError:
            return False
        return current == desired == change.after

    def rollback(
        self,
        operation: Operation,
        change: Change,
        snapshot: _FirewallSnapshot,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        del change, resources
        if not isinstance(snapshot, _FirewallSnapshot):
            raise FirewallDesiredStateError("Invalid firewall rollback snapshot.")

        key = (context.run_id, operation.operation_id)
        transaction = self._transactions.pop(key, None)
        if transaction is not None:
            try:
                restore_apply_backup(
                    transaction.backup_dir,
                    touched_ipv4=transaction.touched_ipv4,
                    touched_ipv6=transaction.touched_ipv6,
                    paths=self._paths,
                )
            except (OSError, FirewallApplyError) as exc:
                raise FirewallDesiredStateError(
                    f"Firewall rollback failed: {type(exc).__name__}"
                ) from exc

        # apply_local_config already rolls back its own partial failure before
        # raising. With or without a completed transaction, require exact
        # pre-Apply runtime/file identity before reporting rollback success.
        current, _ = _runtime_state(snapshot.config, paths=self._paths)
        if current != snapshot.state:
            raise FirewallDesiredStateError(
                "Firewall rollback did not restore the captured runtime state."
            )
