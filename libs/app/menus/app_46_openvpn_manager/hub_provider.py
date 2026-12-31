"""One-way OpenVPN observations. Never serialize the local instance or its paths."""

from __future__ import annotations

from datetime import datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from libs.JBLibs.managed_fs import ManagedFsError
from libs.app.hub.models import (
    OPENVPN_HUB_SCHEMA_VERSION, HubContext, HubOpenVpnCertificate, HubOpenVpnClient,
    HubOpenVpnServer, HubProviderSnapshot,
)

from .client_inventory import Client
from .inventory import Instance, Issue, Role, _public_certificate, check_ca, inspect_inventory
from .revocation import _signed_crl
from .webmin_ca import read_ca_file


HUB_PROVIDER_KEY = "openvpn_inventory"
MIN_SCHEMA_VERSION = OPENVPN_HUB_SCHEMA_VERSION


def _crl(instance: Instance, now: datetime) -> tuple[str, datetime | None, set[int] | None]:
    server = instance.server
    if not server or not server.crl or not instance.ca_certificate:
        return "unknown", None, None
    try:
        crl = _signed_crl(read_ca_file(server.crl).data, _public_certificate(instance.ca_certificate))
        until = crl.next_update_utc
        state = "valid" if until and crl.last_update_utc <= now < until else "outside-validity"
        return state, until, {item.serial_number for item in crl}
    except (OSError, ValueError, ManagedFsError, UnsupportedAlgorithm, x509.DuplicateExtension):
        return "unknown", None, None


def _client(row: Client, linked: bool, crl: set[int] | None) -> HubOpenVpnClient:
    ccd = row.ccd
    ccd_state = "absent" if linked else "unknown"
    if ccd:
        ccd_state = "reserved" if ccd.removed else "present"
    return HubOpenVpnClient(
        row.common_name, ccd_state, str(ccd.fixed_ip) if ccd and ccd.fixed_ip else None,
        row.online, tuple(str(ip) for ip in row.addresses),
        tuple(HubOpenVpnCertificate(
            cert.serial, cert.state.name.lower(), cert.expires, cert.revoked_at,
            None if crl is None else int(cert.serial, 16) in crl,
        ) for cert in row.certificates or ()),
    )


def _server(instance: Instance, now: datetime) -> HubOpenVpnServer:
    server, clients = instance.server, instance.clients
    if (server is None or clients is None or instance.running is None
            or instance.certificates is None
            or {Issue.UNSAFE_PATH, Issue.CCD_UNVERIFIED} & set(instance.issues)):
        # A partial scan must not delete other clients, serials or reservations.
        raise ValueError("Incomplete OpenVPN server inventory.")
    if not clients.links_by_cn:
        status = "unlinked"
    elif not instance.running:
        status = "stopped"
    elif instance.status_stale:
        status = "stale"
    else:
        status = "unknown" if instance.sessions is None else "verified"
    ca = check_ca(instance.ca_certificate, now)
    crl_state, crl_expiry, revoked = _crl(instance, now)
    return HubOpenVpnServer(
        instance.unit, instance.running, str(server.network) if server.network else None,
        str(server.network_v6) if server.network_v6 else None, server.protocol, server.port,
        instance.topology, status, instance.status_at, ca.health.value, ca.expires,
        crl_state, crl_expiry,
        tuple(_client(row, clients.ccd_verified, revoked) for row in clients.rows),
    )


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    try:
        inventory = inspect_inventory(now=context.generated_at)
        if (not inventory.layout.systemd_available
                or any(item.role is Role.UNKNOWN for item in inventory.instances)
                or (not inventory.instances and inventory.layout.config_files)):
            raise ValueError("Incomplete OpenVPN discovery.")
        servers = tuple(
            _server(instance, context.generated_at)
            for instance in inventory.instances if instance.role is Role.SERVER
        )
    except Exception:
        # Source errors are persisted centrally. Never forward a local exception.
        raise ValueError("OpenVPN discovery incomplete. Check the local diagnostics.") from None
    return HubProviderSnapshot(HUB_PROVIDER_KEY, HUB_PROVIDER_KEY, servers, MIN_SCHEMA_VERSION)
