"""Schema 018. Replace one verified host snapshot in the caller's transaction."""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address, IPv4Network, IPv6Network, ip_address
from itertools import groupby
import re
from typing import Any

from .database import _optional_bool, _utc_aware, _utc_naive, _utc_now
from .models import (
    OPENVPN_HUB_SCHEMA_VERSION, HubOpenVpnCertificate, HubOpenVpnClient,
    HubOpenVpnObservation, HubOpenVpnServer, HubProviderSnapshot,
)
from .schema import table_identifier
from .settings import HubSettings


def _validate(server: HubOpenVpnServer) -> None:
    if (not isinstance(server, HubOpenVpnServer) or len(server.unit) > 255
            or not re.fullmatch(r"openvpn(?:[-@][a-zA-Z0-9_.@-]*)?\.service", server.unit)
            or type(server.running) is not bool
            or type(server.port) is not int or not 1 <= server.port <= 65535
            or not re.fullmatch(r"udp[46]?|tcp[46]?(?:-server)?", server.protocol)
            or server.topology not in {None, "subnet", "net30", "p2p"}
            or server.status_state not in {"verified", "stale", "unknown", "unlinked", "stopped"}
            or (server.status_state == "verified" and (not server.running or server.status_at is None))
            or server.ca_state not in {"valid", "outside-validity", "unverified", "not-ca"}
            or server.crl_state not in {"valid", "outside-validity", "unknown"}):
        raise ValueError("Invalid OpenVPN server metadata.")
    network = IPv4Network(server.network) if server.network is not None else None
    if server.network_v6 is not None:
        IPv6Network(server.network_v6)
    serials: set[int] = set()
    names: set[str] = set()
    for client in server.clients:
        if (not isinstance(client, HubOpenVpnClient) or not 1 <= len(client.common_name) <= 256
                or not client.common_name.isprintable() or client.common_name != client.common_name.strip()
                or client.common_name in names
                or client.ccd_state not in {"absent", "present", "reserved", "unknown"}
                or (client.online is not None and type(client.online) is not bool)
                or (client.online is not None) != (server.status_state == "verified")
                or (client.vpn_ips and not client.online)):
            raise ValueError("Invalid OpenVPN client metadata.")
        names.add(client.common_name)
        if client.fixed_ip is not None:
            fixed = IPv4Address(client.fixed_ip)
            if client.ccd_state not in {"present", "reserved"} or not network or fixed not in network:
                raise ValueError("Invalid CCD reservation.")
        for address in client.vpn_ips:
            if "%" in address or str(ip_address(address)) != address:
                raise ValueError("Invalid virtual address.")
        for cert in client.certificates:
            if (not isinstance(cert, HubOpenVpnCertificate)
                    or not re.fullmatch("[A-F0-9]{1,128}", cert.serial) or int(cert.serial, 16) in serials
                    or cert.state not in {"valid", "expired", "revoked"}
                    or (cert.revoked_at is not None and cert.state != "revoked")
                    or (cert.in_crl is not None and type(cert.in_crl) is not bool)):
                raise ValueError("Invalid OpenVPN certificate metadata.")
            serials.add(int(cert.serial, 16))


def replace_inventory(
    cursor: Any, settings: HubSettings, host_id: int, snapshot: HubProviderSnapshot,
) -> int:
    if (snapshot.source_key != "openvpn_inventory" or snapshot.dataset != snapshot.source_key
            or snapshot.min_schema_version != OPENVPN_HUB_SCHEMA_VERSION):
        raise ValueError("Invalid OpenVPN Hub source.")
    servers = table_identifier(settings, "openvpn_servers")
    clients = table_identifier(settings, "openvpn_clients")
    certs = table_identifier(settings, "openvpn_certificates")
    now = _utc_now()
    units: set[str] = set()
    server_rows: list[tuple[object, ...]] = []
    client_rows: list[tuple[object, ...]] = []
    cert_rows: list[tuple[object, ...]] = []
    for server in snapshot.items:
        if not isinstance(server, HubOpenVpnServer) or server.unit in units:
            raise ValueError("Invalid OpenVPN Hub item.")
        _validate(server)
        units.add(server.unit)
        server_rows.append((
            host_id, server.unit, server.running, server.network, server.network_v6, server.protocol,
            server.port, server.topology, server.status_state, _utc_naive(server.status_at),
            server.ca_state, _utc_naive(server.ca_expires_at), server.crl_state,
            _utc_naive(server.crl_expires_at), now,
        ))
        for client in server.clients:
            key = (host_id, server.unit, client.common_name)
            client_rows.append((*key, client.ccd_state, client.fixed_ip, _optional_bool(client.online),
                                ",".join(client.vpn_ips)))
            cert_rows.extend((*key, cert.serial, cert.state, _utc_naive(cert.expires_at),
                              _utc_naive(cert.revoked_at), _optional_bool(cert.in_crl))
                             for cert in client.certificates)
    # Foreign keys cascade only within this host. Never commit an intermediate empty state.
    cursor.execute(f"DELETE FROM {servers} WHERE host_id=%s", (host_id,))
    if server_rows:
        cursor.executemany(
            f"INSERT INTO {servers} (host_id,unit_name,running,network,network_v6,protocol,port,topology,"
            "status_state,status_at,ca_state,ca_expires_at,crl_state,crl_expires_at,observed_at) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)", server_rows,
        )
    if client_rows:
        cursor.executemany(
            f"INSERT INTO {clients} (host_id,unit_name,common_name,ccd_state,fixed_ip,online,vpn_ips) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s)", client_rows,
        )
    if cert_rows:
        cursor.executemany(
            f"INSERT INTO {certs} (host_id,unit_name,common_name,serial,state,expires_at,revoked_at,in_crl) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", cert_rows,
        )
    return len(server_rows)


def _time(value: datetime | None) -> datetime | None:
    return _utc_aware(value) if value is not None else None


def read_inventory(cursor: Any, settings: HubSettings) -> tuple[HubOpenVpnObservation, ...]:
    """Read all three levels at the same instant, including servers and CNs without children."""
    hosts = table_identifier(settings, "hosts")
    sources = table_identifier(settings, "sync_sources")
    servers = table_identifier(settings, "openvpn_servers")
    clients = table_identifier(settings, "openvpn_clients")
    certs = table_identifier(settings, "openvpn_certificates")
    cursor.execute(
        f"SELECT h.id,s.unit_name,COALESCE(NULLIF(h.name,''),NULLIF(h.fqdn,''),h.hostname),"
        "s.observed_at,p.status,s.running,s.network,s.network_v6,s.protocol,s.port,s.topology,"
        "s.status_state,s.status_at,s.ca_state,s.ca_expires_at,s.crl_state,s.crl_expires_at,"
        "c.common_name,c.ccd_state,c.fixed_ip,c.online,c.vpn_ips,"
        "x.serial,x.state,x.expires_at,x.revoked_at,x.in_crl "
        f"FROM {servers} s JOIN {hosts} h ON h.id=s.host_id "
        f"LEFT JOIN {sources} p ON p.host_id=h.id AND p.source_key='openvpn_inventory' "
        f"LEFT JOIN {clients} c ON c.host_id=h.id AND c.unit_name=s.unit_name "
        f"LEFT JOIN {certs} x ON x.host_id=h.id AND x.unit_name=s.unit_name AND x.common_name=c.common_name "
        "ORDER BY 3,h.id,s.unit_name,c.common_name,x.expires_at DESC,x.serial DESC"
    )
    observations: list[HubOpenVpnObservation] = []
    for (_, unit), group in groupby(cursor.fetchall(), key=lambda row: row[:2]):
        rows = list(group)
        (host, observed, source, running, network, v6, proto, port, topology, status, status_at,
         ca, ca_expiry, crl, crl_expiry) = rows[0][2:17]
        users: list[HubOpenVpnClient] = []
        for cn, entries in groupby(rows, key=lambda row: row[17]):
            if cn is None:
                continue
            records = list(entries)
            ccd, fixed, online, ips = records[0][18:22]
            certificates = tuple(
                HubOpenVpnCertificate(serial, state, _utc_aware(expires), _time(revoked),
                                      None if listed is None else bool(listed))
                for serial, state, expires, revoked, listed in (row[22:] for row in records)
                if serial is not None
            )
            users.append(HubOpenVpnClient(cn, ccd, fixed, None if online is None else bool(online),
                                         tuple(ips.split(",")) if ips else (), certificates))
        server = HubOpenVpnServer(
            unit, bool(running), network, v6, proto, port, topology, status, _time(status_at),
            ca, _time(ca_expiry), crl, _time(crl_expiry), tuple(users),
        )
        _validate(server)
        safe_host = str(host) if str(host).isprintable() else "?"
        observations.append(HubOpenVpnObservation(safe_host, _utc_aware(observed), source == "ok", server))
    return tuple(observations)
