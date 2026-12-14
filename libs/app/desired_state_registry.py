"""Production Desired-State capability registry for SysApps.

Capabilities are registered lazily so planning an unrelated document does not
import optional/heavy subsystem stacks before that capability is actually used.
"""
from __future__ import annotations

from libs.JBLibs.desired_state import HandlerRegistry


class _LazyIdentityUserHandler:
    capability = "identity.user"

    def __init__(self, *, acknowledge=None, access_paths=None) -> None:
        self._acknowledge = acknowledge
        self._access_paths = access_paths
        self._delegate = None

    def _handler(self):
        if self._delegate is None:
            from libs.app.identity_user_handler import IdentityUserHandler
            kwargs = {"acknowledge": self._acknowledge}
            if self._access_paths is not None:
                kwargs["access_paths"] = self._access_paths
            self._delegate = IdentityUserHandler(**kwargs)
        return self._delegate

    def plan(self, operation, *, context, resources):
        return self._handler().plan(
            operation,
            context=context,
            resources=resources,
        )

    def snapshot(self, operation, change, *, context, resources):
        return self._handler().snapshot(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def precondition(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().precondition(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )

    def apply(self, operation, change, *, context, resources):
        return self._handler().apply(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def verify(self, operation, change, *, context, resources):
        return self._handler().verify(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def rollback(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().rollback(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )


class _LazyFilesystemHandler:
    def __init__(self, capability: str) -> None:
        self.capability = capability
        self._delegate = None

    def _handler(self):
        if self._delegate is None:
            from libs.app.filesystem_desired_state_handler import (
                FilesystemDirectoryHandler,
                FilesystemFileHandler,
            )
            handlers = {
                "filesystem.file": FilesystemFileHandler,
                "filesystem.directory": FilesystemDirectoryHandler,
            }
            try:
                factory = handlers[self.capability]
            except KeyError as exc:
                raise RuntimeError(
                    f"Unsupported filesystem capability: {self.capability}"
                ) from exc
            self._delegate = factory()
        return self._delegate

    def plan(self, operation, *, context, resources):
        return self._handler().plan(
            operation,
            context=context,
            resources=resources,
        )

    def snapshot(self, operation, change, *, context, resources):
        return self._handler().snapshot(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def precondition(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().precondition(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )

    def apply(self, operation, change, *, context, resources):
        return self._handler().apply(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def verify(self, operation, change, *, context, resources):
        return self._handler().verify(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def rollback(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().rollback(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )


class _LazySystemdHandler:
    def __init__(self, capability: str) -> None:
        self.capability = capability
        self._delegate = None

    def _handler(self):
        if self._delegate is None:
            from libs.app.systemd_desired_state_handler import (
                SystemdServiceHandler,
                SystemdTimerHandler,
            )
            handlers = {
                "systemd.service": SystemdServiceHandler,
                "systemd.timer": SystemdTimerHandler,
            }
            try:
                factory = handlers[self.capability]
            except KeyError as exc:
                raise RuntimeError(
                    f"Unsupported systemd capability: {self.capability}"
                ) from exc
            self._delegate = factory()
        return self._delegate

    def plan(self, operation, *, context, resources):
        return self._handler().plan(
            operation,
            context=context,
            resources=resources,
        )

    def snapshot(self, operation, change, *, context, resources):
        return self._handler().snapshot(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def precondition(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().precondition(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )

    def apply(self, operation, change, *, context, resources):
        return self._handler().apply(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def verify(self, operation, change, *, context, resources):
        return self._handler().verify(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def rollback(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().rollback(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )


class _LazyFirewallHandler:
    capability = "firewall.policy"

    def __init__(self, *, acknowledge=None) -> None:
        self._acknowledge = acknowledge
        self._delegate = None

    def _handler(self):
        if self._delegate is None:
            from libs.app.firewall_desired_state_handler import FirewallPolicyHandler
            self._delegate = FirewallPolicyHandler(
                acknowledge=self._acknowledge,
            )
        return self._delegate

    def plan(self, operation, *, context, resources):
        return self._handler().plan(
            operation,
            context=context,
            resources=resources,
        )

    def snapshot(self, operation, change, *, context, resources):
        return self._handler().snapshot(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def precondition(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().precondition(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )

    def apply(self, operation, change, *, context, resources):
        return self._handler().apply(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def verify(self, operation, change, *, context, resources):
        return self._handler().verify(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def rollback(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().rollback(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )


class _LazyNodeRedHandler:
    capability = "node_red.instance"

    def __init__(self) -> None:
        self._delegate = None

    def _handler(self):
        if self._delegate is None:
            from libs.app.node_red_desired_state_handler import NodeRedInstanceHandler
            self._delegate = NodeRedInstanceHandler()
        return self._delegate

    def plan(self, operation, *, context, resources):
        return self._handler().plan(
            operation,
            context=context,
            resources=resources,
        )

    def snapshot(self, operation, change, *, context, resources):
        return self._handler().snapshot(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def precondition(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().precondition(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )

    def apply(self, operation, change, *, context, resources):
        return self._handler().apply(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def verify(self, operation, change, *, context, resources):
        return self._handler().verify(
            operation,
            change,
            context=context,
            resources=resources,
        )

    def rollback(
        self,
        operation,
        change,
        snapshot,
        *,
        context,
        resources,
    ):
        return self._handler().rollback(
            operation,
            change,
            snapshot,
            context=context,
            resources=resources,
        )


def build_registry(
    *,
    identity_acknowledge=None,
    identity_access_paths=None,
    firewall_acknowledge=None,
) -> HandlerRegistry:
    registry = HandlerRegistry()
    registry.register(
        _LazyIdentityUserHandler(
            acknowledge=identity_acknowledge,
            access_paths=identity_access_paths,
        )
    )
    registry.register(_LazyFilesystemHandler("filesystem.file"))
    registry.register(_LazyFilesystemHandler("filesystem.directory"))
    registry.register(_LazySystemdHandler("systemd.service"))
    registry.register(_LazySystemdHandler("systemd.timer"))
    registry.register(_LazyFirewallHandler(acknowledge=firewall_acknowledge))
    registry.register(_LazyNodeRedHandler())
    return registry
