"""Version 1 public telemetry contract. Unknown observations are JSON null.

Only explicitly declared non-secret fields are serialized. Configuration,
exception text, environment, passwords and command output are never exported.
Collection success is independent of observed service health.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

CollectionState = Literal["ok", "partial", "unknown"]


@dataclass(frozen=True)
class ServiceObservation:
    name: str
    installed: int | None = None
    running: int | None = None
    enabled: int | None = None
    active_state: str = "unknown"
    sub_state: str = "unknown"


@dataclass(frozen=True)
class SambaObservation:
    collection_state: CollectionState
    service: ServiceObservation
    tcp_open: int | None = None
    healthy: int | None = None
    error_code: str = ""


@dataclass(frozen=True)
class CifsMountObservation:
    id: str
    source: str
    target: str
    expected: int
    mounted: int


@dataclass(frozen=True)
class CifsObservation:
    collection_state: CollectionState
    mounts: tuple[CifsMountObservation, ...] = ()
    configured_count: int | None = None
    mounted_count: int | None = None
    missing_count: int | None = None
    unexpected_count: int | None = None
    healthy: int | None = None
    error_code: str = ""


@dataclass(frozen=True)
class NodeRedObservation:
    id: str
    system_user: str
    title: str
    service: ServiceObservation
    port: int | None = None
    tcp_open: int | None = None
    healthy: int | None = None
    error_code: str = ""


@dataclass(frozen=True)
class NodeRedCollection:
    collection_state: CollectionState
    instances: tuple[NodeRedObservation, ...] = ()
    error_code: str = ""


@dataclass(frozen=True)
class StatusSnapshot:
    schema_version: int
    generated_at: int
    sysapps_version: str
    hostname: str
    host_id: str
    collection_ok: int
    samba: SambaObservation
    cifs: CifsObservation
    node_red: NodeRedCollection

    def to_dict(self) -> dict[str, object]:
        """Serialize the allowlisted schema, never an arbitrary backend object."""
        return asdict(self)
