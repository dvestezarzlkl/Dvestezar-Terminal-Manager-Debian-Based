"""Guarded Desired-State handler for an existing Node-RED instance.

The capability intentionally reuses Node-RED Manager ownership:
- cfg_data owns muj-node-config.js parsing/writing and Hub refresh;
- c_service_node owns the instance systemd unit;
- reversible systemd state helpers own enabled/running mutation.

It does not install/remove/update instances, transport editor/UI password hashes,
manage firewall bindings, write arbitrary JavaScript, or invoke generic shell
commands.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Callable, Iterable, Mapping

from libs.JBLibs.desired_state import (
    Change,
    ChangeRisk,
    Operation,
    PlanContext,
    ResourceStore,
)

from libs.app.systemd_desired_state_handler import (
    SystemdHandlerError,
    SystemdUnitState,
    mutate_reversible_unit_state,
    read_reversible_unit_state,
)


CAPABILITY = "node_red.instance"
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_MAX_TITLE_LEN = 160


class NodeRedDesiredStateError(RuntimeError):
    pass


@dataclass(frozen=True)
class NodeRedInstanceState:
    title: str
    port: int
    service: SystemdUnitState


@dataclass(frozen=True)
class _DesiredState:
    title: str
    port: int
    enabled: bool
    running: bool

    def as_state(self) -> NodeRedInstanceState:
        return NodeRedInstanceState(
            title=self.title,
            port=self.port,
            service=SystemdUnitState(
                enabled_state="enabled" if self.enabled else "disabled",
                active_state="active" if self.running else "inactive",
            ),
        )


ConfigFactory = Callable[[str], Any]
UsersProvider = Callable[[], Iterable[Any]]


def _default_config_factory(username: str):
    from libs.app.c_cfg import cfg_data

    return cfg_data(username)


def _default_users_provider():
    from libs.app.appHelper import getSysUsers

    return getSysUsers()


def _subject(operation: Operation) -> str:
    if operation.capability != CAPABILITY:
        raise NodeRedDesiredStateError("Node-RED handler capability mismatch.")
    if operation.action != "ensure":
        raise NodeRedDesiredStateError(
            "node_red.instance supports only action='ensure'."
        )
    if not isinstance(operation.subject, str):
        raise NodeRedDesiredStateError("Node-RED subject must be a system user.")
    username = operation.subject.strip()
    if username != operation.subject or _USER_RE.fullmatch(username) is None:
        raise NodeRedDesiredStateError("Invalid Node-RED system user subject.")
    return username


def _desired(operation: Operation) -> _DesiredState:
    _subject(operation)
    if not isinstance(operation.params, Mapping):
        raise NodeRedDesiredStateError("Node-RED params must be an object.")
    required = {"title", "port", "enabled", "running"}
    if set(operation.params) != required:
        raise NodeRedDesiredStateError(
            "node_red.instance requires exactly title, port, enabled and running."
        )

    title = operation.params["title"]
    if not isinstance(title, str):
        raise NodeRedDesiredStateError("Node-RED title must be text.")
    title = title.strip()
    if (
        not title
        or len(title) > _MAX_TITLE_LEN
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in title)
    ):
        raise NodeRedDesiredStateError(
            "Node-RED title must be non-empty printable text up to "
            f"{_MAX_TITLE_LEN} characters."
        )

    port = operation.params["port"]
    if isinstance(port, bool) or not isinstance(port, int):
        raise NodeRedDesiredStateError("Node-RED port must be an integer.")
    if port < 1 or port > 65535:
        raise NodeRedDesiredStateError("Node-RED port must be in range 1..65535.")

    enabled = operation.params["enabled"]
    running = operation.params["running"]
    if type(enabled) is not bool or type(running) is not bool:
        raise NodeRedDesiredStateError(
            "Node-RED enabled and running must be booleans."
        )

    return _DesiredState(
        title=title,
        port=port,
        enabled=enabled,
        running=running,
    )


class NodeRedInstanceHandler:
    capability = CAPABILITY

    def __init__(
        self,
        *,
        config_factory: ConfigFactory | None = None,
        users_provider: UsersProvider | None = None,
    ) -> None:
        self._config_factory = config_factory or _default_config_factory
        self._users_provider = users_provider or _default_users_provider

    def _config(self, username: str):
        try:
            cfg = self._config_factory(username)
        except Exception as exc:
            raise NodeRedDesiredStateError(
                f"Cannot construct Node-RED instance config: {type(exc).__name__}"
            ) from exc
        error = str(getattr(cfg, "err", "") or "").strip()
        service = getattr(cfg, "service", None)
        if error or service is None:
            raise NodeRedDesiredStateError(
                "Node-RED instance is missing or its framework config is invalid."
            )
        return cfg

    def _state(self, username: str) -> NodeRedInstanceState:
        cfg = self._config(username)
        try:
            service = read_reversible_unit_state(cfg.service)
        except SystemdHandlerError as exc:
            raise NodeRedDesiredStateError(
                f"Node-RED service state is not safely reversible: {exc}"
            ) from exc
        try:
            port = int(cfg.port)
        except (TypeError, ValueError) as exc:
            raise NodeRedDesiredStateError(
                "Node-RED instance has an invalid configured port."
            ) from exc
        return NodeRedInstanceState(
            title=str(cfg.title),
            port=port,
            service=service,
        )

    def _check_port_available(self, username: str, port: int) -> None:
        try:
            entries = tuple(self._users_provider())
        except Exception as exc:
            raise NodeRedDesiredStateError(
                f"Cannot enumerate Node-RED instances: {type(exc).__name__}"
            ) from exc

        for item in entries:
            try:
                other = str(item[1])
            except Exception as exc:
                raise NodeRedDesiredStateError(
                    "Node-RED instance inventory is invalid."
                ) from exc
            if other == username:
                continue
            cfg = self._config(other)
            try:
                other_port = int(cfg.port)
            except (TypeError, ValueError) as exc:
                raise NodeRedDesiredStateError(
                    f"Node-RED instance {other} has an invalid port."
                ) from exc
            if other_port == port:
                raise NodeRedDesiredStateError(
                    f"Node-RED port {port} is already owned by another instance."
                )

    def _save_config(
        self,
        username: str,
        *,
        title: str,
        port: int,
    ) -> None:
        self._check_port_available(username, port)
        cfg = self._config(username)
        cfg.title = title
        cfg.port = port
        cfg.changed = True
        try:
            cfg.save()
        except Exception as exc:
            raise NodeRedDesiredStateError(
                f"Node-RED framework Save failed: {type(exc).__name__}"
            ) from exc

        current = self._config(username)
        if str(current.title) != title or int(current.port) != port:
            raise NodeRedDesiredStateError(
                "Node-RED framework Save did not verify title/port state."
            )

    def _restore_service(
        self,
        username: str,
        target: SystemdUnitState,
    ) -> None:
        cfg = self._config(username)
        try:
            mutate_reversible_unit_state(
                cfg.service,
                target,
                recover_failed=True,
            )
        except SystemdHandlerError as exc:
            raise NodeRedDesiredStateError(
                f"Node-RED service mutation failed: {exc}"
            ) from exc

    def plan(
        self,
        operation: Operation,
        *,
        context: PlanContext,
        resources: ResourceStore,
    ) -> tuple[Change, ...]:
        del context, resources
        username = _subject(operation)
        desired = _desired(operation)
        current = self._state(username)
        self._check_port_available(username, desired.port)
        after = desired.as_state()

        fields: list[str] = []
        if current.title != after.title:
            fields.append("title")
        if current.port != after.port:
            fields.append("port")
        if current.service.enabled != after.service.enabled:
            fields.append("enabled")
        if current.service.running != after.service.running:
            fields.append("running")
        changed = bool(fields)

        return (
            Change(
                operation_id=operation.operation_id,
                capability=operation.capability,
                action=operation.action,
                subject=operation.subject,
                before=current,
                after=after,
                risk=ChangeRisk.GUARDED,
                reason=(
                    "Node-RED instance drift: " + ", ".join(fields)
                    if changed
                    else "Node-RED instance already matches desired state"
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
    ) -> NodeRedInstanceState:
        del change, context, resources
        return self._state(_subject(operation))

    def precondition(
        self,
        operation: Operation,
        change: Change,
        snapshot: NodeRedInstanceState,
        *,
        context,
        resources: ResourceStore,
    ) -> bool:
        del operation, context, resources
        return isinstance(snapshot, NodeRedInstanceState) and snapshot == change.before

    def apply(
        self,
        operation: Operation,
        change: Change,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        del context, resources
        username = _subject(operation)
        desired = _desired(operation)
        if not isinstance(change.after, NodeRedInstanceState):
            raise NodeRedDesiredStateError("Invalid Node-RED desired Change state.")

        current = self._state(username)
        if current.title != desired.title or current.port != desired.port:
            self._save_config(
                username,
                title=desired.title,
                port=desired.port,
            )

        # cfg_data.save() restarts the instance by design, so always restore the
        # exact desired runtime state after any config Save.
        self._restore_service(username, change.after.service)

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
            username = _subject(operation)
            desired = _desired(operation)
            self._check_port_available(username, desired.port)
            return self._state(username) == change.after
        except NodeRedDesiredStateError:
            return False

    def rollback(
        self,
        operation: Operation,
        change: Change,
        snapshot: NodeRedInstanceState,
        *,
        context,
        resources: ResourceStore,
    ) -> None:
        del change, context, resources
        username = _subject(operation)
        if not isinstance(snapshot, NodeRedInstanceState):
            raise NodeRedDesiredStateError("Invalid Node-RED rollback snapshot.")

        current = self._state(username)
        if current.title != snapshot.title or current.port != snapshot.port:
            self._save_config(
                username,
                title=snapshot.title,
                port=snapshot.port,
            )
        self._restore_service(username, snapshot.service)

        if self._state(username) != snapshot:
            raise NodeRedDesiredStateError(
                "Node-RED rollback did not restore the captured state."
            )
