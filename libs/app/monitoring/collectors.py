"""Compose existing JBLibs/Node-RED readers. No repair, mounts or service changes."""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import re
import socket
import sys

from .models import (
    CifsMountObservation, CifsObservation, NodeRedCollection,
    NodeRedObservation, SambaObservation, ServiceObservation,
)

MAX_INSTANCES = 1000
_USER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")


def tcp_open(port: int) -> int:
    """Bounded local TCP reachability only; does not execute Node-RED flows."""
    from libs.JBLibs.helper import getInterfaces

    # Also handle a service bound exclusively to a LAN/VPN address. Never probe
    # a configured remote host or DNS name; only this machine's own interfaces.
    addresses = ["127.0.0.1", "::1"]
    for interface in getInterfaces(False):
        addresses.extend(interface.ipv4_addresses)
        addresses.extend(interface.ipv6_addresses)
    for address in dict.fromkeys(addresses[:32]):
        try:
            with socket.create_connection((address, port), timeout=0.25):
                return 1
        except OSError:
            continue
    return 0


def service_observation(unit: object) -> ServiceObservation:
    """Read an existing JBLibs service, preserving failed queries as unknown."""
    from libs.JBLibs.systemdService import c_service

    if not isinstance(unit, c_service):
        raise TypeError("expected shared JBLibs service")
    name = unit.fullName
    if not unit.ok:
        return ServiceObservation(name, installed=0)
    status = unit.status()
    if status is None or status.LoadState != "loaded" or status.ActiveState == "unknown":
        return ServiceObservation(name, installed=1)
    active = str(status.ActiveState)
    return ServiceObservation(name, 1, int(active == "active"),
                              int(bool(status.UnitFileState)), active, str(status.SubState))


def collect_samba() -> SambaObservation:
    """Observe SMB daemon and local TCP/445; an absent daemon is distinct."""
    from libs.JBLibs.systemdService import c_service

    service = service_observation(c_service("smbd"))
    if service.installed == 0:
        return SambaObservation("ok", service)
    if service.running is None:
        return SambaObservation("unknown", service, error_code="service_query_failed")
    reachable = tcp_open(445)
    return SambaObservation("ok", service, reachable, int(bool(service.running and reachable)))


def collect_cifs() -> CifsObservation:
    """Use exactly the complete invariant shared by interactive Apply and boot."""
    from libs.JBLibs.sftp.sambaPoint import smbHelp

    configured = smbHelp.getConfiguredManagedCIFS()
    mounted = smbHelp.getMountedManagedCIFS()
    missing, unexpected = smbHelp.getManagedCIFSInvariant(configured, mounted)
    expected_set, live_set = set(configured), set(mounted)
    if len(expected_set | live_set) > MAX_INSTANCES:
        raise ValueError("inventory too large")
    rows = tuple(CifsMountObservation(
        hashlib.sha256((source + "\x00" + target).encode()).hexdigest()[:32],
        source, target, int((source, target) in expected_set), int((source, target) in live_set),
    ) for source, target in sorted(expected_set | live_set))
    return CifsObservation("ok", rows, len(expected_set), len(live_set), len(missing),
                           len(unexpected), int(not missing and not unexpected))


def collect_node_red() -> NodeRedCollection:
    """Discover the menu's exact instance set and read its existing config model."""
    from libs.app.c_cfg import cfg_data
    from libs.app.c_service_node import c_service_node
    from libs.app.node_red_inventory import getSysUsers

    users = getSysUsers()
    if len(users) > MAX_INSTANCES:
        raise ValueError("inventory too large")
    rows: list[NodeRedObservation] = []
    for _, username in users:
        # Discovery reads directory names; validate before the legacy cfg_data API.
        if _USER.fullmatch(username) is None:
            raise ValueError("invalid instance owner")
        service = service_observation(c_service_node(username))
        try:
            config = cfg_data(username)
            if config.err or not 1 <= config.port <= 65535:
                raise ValueError("configuration invalid")
            reachable = tcp_open(config.port)
            healthy = None if service.running is None else int(bool(service.running and reachable))
            rows.append(NodeRedObservation(username, username, str(config.title)[:160], service,
                                           config.port, reachable, healthy))
        except (OSError, ValueError, TypeError, KeyError):
            # Never include parser exceptions: they may contain credential source.
            rows.append(NodeRedObservation(username, username, username, service,
                                           error_code="configuration_unreadable"))
    state = "partial" if any(row.error_code or row.healthy is None for row in rows) else "ok"
    return NodeRedCollection(state, tuple(rows))


def main(args: list[str] | None = None) -> int:
    """Private bounded-worker entrypoint with a fixed collector allowlist."""
    values = sys.argv[1:] if args is None else args
    registry = {"samba": collect_samba, "cifs": collect_cifs, "node_red": collect_node_red}
    if len(values) != 1 or values[0] not in registry:
        return 2
    try:
        data = asdict(registry[values[0]]())
    except Exception:
        # The orchestrator supplies a typed unknown section and a safe reason.
        return 1
    print(json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
