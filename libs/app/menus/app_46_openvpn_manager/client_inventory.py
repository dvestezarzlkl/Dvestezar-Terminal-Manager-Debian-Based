"""Public OpenSSL, CCD and OpenVPN status metadata for the client overview."""

from __future__ import annotations

from collections import defaultdict
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_address
from pathlib import Path
import re


IPAddress = IPv4Address | IPv6Address


class CertificateState(Enum):
    VALID = "V"
    EXPIRED = "E"
    REVOKED = "R"


@dataclass(frozen=True)
class CertificateRecord:
    """One historical serial from the OpenSSL index, even after renewal or revoke."""

    common_name: str | None
    serial: str
    expires: datetime
    state: CertificateState
    revoked_at: datetime | None = None


def current_record(records: tuple[CertificateRecord, ...] | None) -> CertificateRecord | None:
    """A previous revoked serial must not hide the single remaining certificate."""
    candidates = [r for r in records or () if r.state is not CertificateState.REVOKED]
    return candidates[0] if len(candidates) == 1 else None


@dataclass(frozen=True)
class CCDProfile:
    path: Path
    fixed_ip: IPv4Address | None
    routes: int
    pushes: int
    removed: bool = False


@dataclass(frozen=True)
class Connection:
    """One active status row. A connection can have both IPv4 and IPv6."""

    common_name: str
    peer: str
    addresses: tuple[IPAddress, ...]


@dataclass(frozen=True)
class Client:
    common_name: str
    certificates: tuple[CertificateRecord, ...] | None
    ccd: CCDProfile | None
    connections: tuple[Connection, ...] | None

    @property
    def online(self) -> bool | None:
        """Unknown when the runtime snapshot or identity match could not be verified."""
        return None if self.connections is None else bool(self.connections)

    @property
    def addresses(self) -> tuple[IPAddress, ...]:
        return tuple(dict.fromkeys(ip for row in self.connections or () for ip in row.addresses))


@dataclass(frozen=True)
class ClientOverview:
    rows: tuple[Client, ...]
    ccd_verified: bool
    links_by_cn: bool


def _identity(value: str) -> str:
    if not value or len(value) > 256 or not value.isprintable():
        raise ValueError("unverified client identity")
    return value


def _as_utc(value: str) -> datetime:
    if re.fullmatch(r"[0-9]{12}Z", value):
        year = int(value[:2])
        value = f"{(1900 if year >= 50 else 2000) + year:04d}{value[2:]}"
    if not re.fullmatch(r"[0-9]{14}Z", value):
        raise ValueError("unrecognized CA expiry")
    return datetime.strptime(value, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def certificate_records(text: str, now: datetime) -> tuple[CertificateRecord, ...]:
    """Read the OpenSSL CA database without consulting its key or custom serial file."""
    records: list[CertificateRecord] = []
    serials: set[int] = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 6 or not re.fullmatch(r"[0-9a-fA-F]{1,128}", fields[3]):
            raise ValueError("invalid OpenSSL CA index")
        state = CertificateState(fields[0])
        expiry = _as_utc(fields[1])
        if state is CertificateState.VALID and expiry <= now:
            state = CertificateState.EXPIRED
        serial = int(fields[3], 16)
        if serial in serials:
            raise ValueError("duplicate OpenSSL CA serial")
        serials.add(serial)
        # Webmin/OpenSSL stores a slash-delimited subject. Ambiguous names
        # stay in CA totals and are never guessed from a file name.
        names = re.findall(r"(?<!\\)/CN=([^/\\]+)(?=/|$)", fields[5])
        name = names[0] if len(names) == 1 and len(names[0]) <= 256 and names[0].isprintable() else None
        revoked_at = None
        if state is CertificateState.REVOKED and fields[2]:
            # OpenSSL optionally suffixes the time with a reason and its arguments.
            try:
                revoked_at = _as_utc(fields[2].split(",", 1)[0])
            except ValueError:
                pass  # An unreadable timestamp never makes a revoked serial usable.
        records.append(CertificateRecord(name, fields[3].upper(), expiry, state, revoked_at))
    return tuple(records)


def _legacy_connections(lines: list[str], network: IPv4Network | None) -> tuple[Connection, ...]:
    if lines[0] != "OpenVPN CLIENT LIST":
        raise ValueError("unexpected OpenVPN status v1")
    header = next((i for i, line in enumerate(lines) if line.startswith("Common Name,Real Address,")), -1)
    if header < 0:
        raise ValueError("missing OpenVPN v1 status client header")
    routes_header = lines.index("ROUTING TABLE", header + 1)
    stats_header = lines.index("GLOBAL STATS", routes_header + 1)
    if not lines[routes_header + 1].startswith("Virtual Address,Common Name,Real Address,"):
        raise ValueError("missing OpenVPN v1 status routing header")

    addresses: dict[tuple[str, str], list[IPAddress]] = defaultdict(list)
    for route in csv.reader(lines[routes_header + 2:stats_header], strict=True):
        if len(route) != 4:
            raise ValueError("malformed OpenVPN v1 status route")
        target, cn, peer, _ = route
        if "/" in target:
            continue
        try:
            ip = ip_address(target)
        except ValueError:
            continue
        if (isinstance(ip, IPv4Address) and network is not None and ip in network) or isinstance(ip, IPv6Address):
            addresses[(cn, peer)].append(ip)

    clients: list[Connection] = []
    for row in csv.reader(lines[header + 1:routes_header], strict=True):
        if len(row) != 5:
            raise ValueError("malformed OpenVPN v1 client status")
        name, peer = _identity(row[0]), _identity(row[1])
        clients.append(Connection(name, peer, tuple(dict.fromkeys(addresses[(name, peer)]))))
    return tuple(clients)


def connections_from_status(
    text: str, version: int, network: IPv4Network | None,
) -> tuple[Connection, ...]:
    """Read only a complete status snapshot. V1 joins routes by CN and real peer."""
    lines = text.splitlines()
    if not lines or lines[-1].strip() != "END":
        raise ValueError("incomplete OpenVPN status")
    if version == 1:
        return _legacy_connections(lines, network)
    if version not in {2, 3}:
        raise ValueError("unsupported OpenVPN status version")
    rows = list(csv.reader(lines, delimiter="," if version == 2 else "\t", strict=True))
    headers = [row[2:] for row in rows if row[:2] == ["HEADER", "CLIENT_LIST"]]
    if len(headers) != 1 or len(set(headers[0])) != len(headers[0]):
        raise ValueError("missing or ambiguous OpenVPN status client header")
    header = headers[0]
    name_col = 1 + header.index("Common Name")
    peer_col = 1 + header.index("Real Address")
    ip_columns = [1 + header.index(name) for name in ("Virtual Address", "Virtual IPv6 Address") if name in header]

    clients: list[Connection] = []
    for row in rows:
        if not row or row[0] != "CLIENT_LIST":
            continue
        if len(row) != 1 + len(header):
            raise ValueError("malformed OpenVPN client status")
        addresses = tuple(dict.fromkeys(ip_address(row[col]) for col in ip_columns if row[col]))
        clients.append(Connection(_identity(row[name_col]), _identity(row[peer_col]), addresses))
    return tuple(clients)


def client_overview(
    certificates: tuple[CertificateRecord, ...] | None,
    profiles: tuple[CCDProfile, ...] | None,
    connections: tuple[Connection, ...] | None,
    *,
    server_serial: int | None,
    server_common_name: str | None = None,
    links_by_cn: bool,
) -> ClientOverview:
    """Join canonical records by exact CN and preserve unverified source states."""
    cert_by_cn: dict[str, list[CertificateRecord]] = defaultdict(list)
    for cert in certificates or ():
        if (cert.common_name is not None and int(cert.serial, 16) != server_serial
                and cert.common_name != server_common_name):
            cert_by_cn[cert.common_name].append(cert)

    # Username-based or alternative X.509 identities cannot be correlated to
    # certificate CN without a separate, verified mapping.
    ccd_by_cn = {profile.path.name: profile for profile in profiles or ()} if links_by_cn else {}
    online_by_cn: dict[str, list[Connection]] = defaultdict(list)
    if links_by_cn:
        for connection in connections or ():
            online_by_cn[connection.common_name].append(connection)

    names = sorted(cert_by_cn.keys() | ccd_by_cn.keys() | online_by_cn.keys(), key=lambda cn: (cn.casefold(), cn))
    clients = tuple(
        Client(
            cn,
            tuple(sorted(cert_by_cn[cn], key=lambda cert: (cert.expires, int(cert.serial, 16)), reverse=True))
            if certificates is not None else None,
            ccd_by_cn.get(cn),
            tuple(online_by_cn[cn]) if connections is not None and links_by_cn else None,
        )
        for cn in names
    )
    return ClientOverview(clients, links_by_cn and profiles is not None, links_by_cn)
