from __future__ import annotations

from dataclasses import dataclass
import re
import socket
from typing import Any

from libs.app import cfg


_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_DATABASE_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
HUB_DB_ROUTE_AUTO = "auto"
HUB_DB_ROUTE_MAIN = "main"
HUB_DB_ROUTE_LOCAL = "local"
HUB_DB_ROUTES = (
    HUB_DB_ROUTE_AUTO,
    HUB_DB_ROUTE_MAIN,
    HUB_DB_ROUTE_LOCAL,
)
HUB_DB_LOCAL_HOST_DEFAULT = "sys_apps.local"
HUB_DB_LOCAL_PORT_DEFAULT = 33890
_LOCAL_PROBE_TIMEOUT_SECONDS = 1.0


def _port(value: object, default: int) -> int:
    try:
        return int(value or default)
    except (TypeError, ValueError):
        return default


def _route(value: object) -> str:
    selected = str(value or HUB_DB_ROUTE_AUTO).strip().lower()
    return selected if selected in HUB_DB_ROUTES else HUB_DB_ROUTE_AUTO


def _local_endpoint_reachable(host: str, port: int) -> bool:
    """Return whether the local profile accepts a short TCP connection.

    This is deliberately a transport probe, not an ICMP ping. It does not
    authenticate to MySQL and never changes the selected profile after the
    caller has created its HubSettings instance.
    """
    if not host or not 1 <= port <= 65535:
        return False
    try:
        with socket.create_connection(
            (host, port), timeout=_LOCAL_PROBE_TIMEOUT_SECONDS
        ):
            return True
    except (OSError, ValueError):
        return False


@dataclass(frozen=True)
class HubSettings:
    enabled: bool
    host: str
    port: int
    user: str
    password: str
    database: str
    prefix: str
    connect_timeout: int
    auto_sync: bool
    # These fields are runtime routing metadata. They are intentionally not
    # exported to central settings packages.
    main_host: str | None = None
    main_port: int | None = None
    local_host: str = HUB_DB_LOCAL_HOST_DEFAULT
    local_port: int = HUB_DB_LOCAL_PORT_DEFAULT
    route: str = HUB_DB_ROUTE_MAIN
    source: str = HUB_DB_ROUTE_MAIN

    @classmethod
    def from_cfg(cls, *, resolve_route: bool = True) -> "HubSettings":
        enabled = bool(getattr(cfg, "HUB_ENABLED", False))
        main_host = str(getattr(cfg, "HUB_DB_HOST", "") or "").strip()
        main_port = _port(getattr(cfg, "HUB_DB_PORT", 3306), 3306)
        local_host = str(
            getattr(cfg, "HUB_DB_LOCAL_HOST", HUB_DB_LOCAL_HOST_DEFAULT) or ""
        ).strip()
        local_port = _port(
            getattr(cfg, "HUB_DB_LOCAL_PORT", HUB_DB_LOCAL_PORT_DEFAULT),
            HUB_DB_LOCAL_PORT_DEFAULT,
        )
        route = _route(getattr(cfg, "HUB_DB_ROUTE", HUB_DB_ROUTE_AUTO))
        source = route if route in (HUB_DB_ROUTE_MAIN, HUB_DB_ROUTE_LOCAL) else HUB_DB_ROUTE_MAIN
        if (
            resolve_route
            and enabled
            and route == HUB_DB_ROUTE_AUTO
            and _local_endpoint_reachable(local_host, local_port)
        ):
            source = HUB_DB_ROUTE_LOCAL

        if source == HUB_DB_ROUTE_LOCAL:
            host, port = local_host, local_port
        else:
            host, port = main_host, main_port

        return cls(
            enabled=enabled,
            host=host,
            port=port,
            user=str(getattr(cfg, "HUB_DB_USER", "") or "").strip(),
            password=str(getattr(cfg, "HUB_DB_PASSWORD", "") or ""),
            database=str(getattr(cfg, "HUB_DB_NAME", "sys_apps") or "sys_apps").strip(),
            prefix=str(getattr(cfg, "HUB_DB_PREFIX", "sysapps_") or "sysapps_").strip(),
            connect_timeout=_port(getattr(cfg, "HUB_CONNECT_TIMEOUT", 3), 3),
            auto_sync=bool(getattr(cfg, "HUB_AUTO_SYNC", True)),
            main_host=main_host,
            main_port=main_port,
            local_host=local_host,
            local_port=local_port,
            route=route,
            source=source,
        )

    def validate(self, require_enabled: bool = False) -> tuple[bool, str]:
        if require_enabled and not self.enabled:
            return False, "SysApps Hub is disabled."
        if require_enabled or self.enabled:
            if not self.host:
                return False, "Database host is not configured."
            if not self.user:
                return False, "Database user is not configured."
        if not 1 <= self.port <= 65535:
            return False, "Database port must be between 1 and 65535."
        if not _DATABASE_RE.fullmatch(self.database):
            return False, "Database name may contain only letters, digits and underscore."
        if not _IDENTIFIER_RE.fullmatch(self.prefix):
            return False, "Table prefix must start with a lowercase letter and contain only lowercase letters, digits and underscore."
        if not 1 <= self.connect_timeout <= 30:
            return False, "Connect timeout must be between 1 and 30 seconds."
        return True, ""

    def redact_error(self, value: object) -> str:
        text = str(value or "")
        if self.password:
            text = text.replace(self.password, "***")
        return text

    def export_dict(self) -> dict[str, Any]:
        # The central package carries the main/legacy endpoint only. Local
        # routing, local endpoint and effective source are machine-local.
        return {
            "enabled": self.enabled,
            "host": self.main_host if self.main_host is not None else self.host,
            "port": self.main_port if self.main_port is not None else self.port,
            "user": self.user,
            "password": self.password,
            "database": self.database,
            "prefix": self.prefix,
            "connect_timeout": self.connect_timeout,
            "auto_sync": self.auto_sync,
        }


def settings_from_dict(values: dict[str, Any]) -> HubSettings:
    if not isinstance(values, dict):
        raise TypeError("Hub settings must be an object.")
    candidate = HubSettings(
        enabled=bool(values.get("enabled", True)),
        host=str(values.get("host", "") or "").strip(),
        port=int(values.get("port", 3306)),
        user=str(values.get("user", "") or "").strip(),
        password=str(values.get("password", "") or ""),
        database=str(values.get("database", "sys_apps") or "sys_apps").strip(),
        prefix=str(values.get("prefix", "sysapps_") or "sysapps_").strip(),
        connect_timeout=int(values.get("connect_timeout", 3)),
        auto_sync=bool(values.get("auto_sync", True)),
        main_host=str(values.get("host", "") or "").strip(),
        main_port=int(values.get("port", 3306)),
    )
    ok, error = candidate.validate()
    if not ok:
        raise ValueError(error)
    return candidate


def apply_settings(values: dict[str, Any], save: bool = True) -> HubSettings:
    candidate = settings_from_dict(values)

    cfg.HUB_ENABLED = candidate.enabled
    cfg.HUB_DB_HOST = candidate.host
    cfg.HUB_DB_PORT = candidate.port
    cfg.HUB_DB_USER = candidate.user
    cfg.HUB_DB_PASSWORD = candidate.password
    cfg.HUB_DB_NAME = candidate.database
    cfg.HUB_DB_PREFIX = candidate.prefix
    cfg.HUB_CONNECT_TIMEOUT = candidate.connect_timeout
    cfg.HUB_AUTO_SYNC = candidate.auto_sync
    if save:
        cfg.save()
    return candidate
