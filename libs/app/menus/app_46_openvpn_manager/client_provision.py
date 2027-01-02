"""Plan and apply one local OpenVPN client using an established Webmin CA."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network, ip_address
from itertools import chain, islice
import json
from pathlib import Path
import re
import socket
import tempfile
from typing import Callable
import unicodedata

from libs.JBLibs.managed_fs import ManagedPathSnapshot

from libs.app.runtime_lock import touch_runtime_operation

from .inventory import (
    CAHealth, Instance, Role, Roots, ServerSettings, _read_text, _under_roots, check_ca, inspect_named_instance,
)
from .issuance_files import (
    Change, PendingIssuance, commit_issuance, issuance_lock, load_pending, recover_issuance,
    snapshot_output, trusted_directory,
)
from .webmin_ca import IssuedClient, WebminCA, find_webmin_ca, issue_staged, read_ca_file
from .routes import CCDRoute, render_ccd_routes, validate_routes


class ProvisionError(ValueError):
    """The client draft cannot be used safely for this OpenVPN instance."""


_CN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
_HOST = re.compile(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PROTOCOLS = {
    "udp": "udp", "udp4": "udp4", "udp6": "udp6",
    "tcp": "tcp-client", "tcp-server": "tcp-client",
    "tcp4-server": "tcp4-client", "tcp6-server": "tcp6-client",
}
_DEFAULTS = ".sysapps-client-defaults.json"
_METADATA = "sysapps-client.json"


@dataclass(frozen=True)
class ClientDraft:
    name: str
    common_name: str
    address: IPv4Address
    server_host: str
    validity_days: int
    branch: str = ""
    description: str = ""
    routes: tuple[CCDRoute, ...] = ()


@dataclass(frozen=True)
class Target:
    instance: Instance
    server: ServerSettings
    ca: WebminCA
    ccd: Path
    clients_root: Path
    clients: Path
    host: str

    @property
    def network(self) -> IPv4Network:
        assert self.server.network is not None
        return self.server.network


@dataclass(frozen=True)
class IssuanceResult:
    client: ClientDraft
    profile_path: Path
    inline_profile_path: Path
    serial: str


def valid_cn(value: str) -> bool:
    return _CN.fullmatch(value) is not None


def suggested_cn(name: str) -> str:
    if valid_cn(name):
        return name
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", ascii_name).strip("._-")[:63].rstrip("._-").lower()


def valid_host(host: str) -> bool:
    if "%" in host:
        return False
    try:
        address = ip_address(host)
    except ValueError:
        return _HOST.fullmatch(host) is not None
    return not address.is_unspecified and not address.is_multicast


def _read_default_host(path: Path) -> str | None:
    snapshot = snapshot_output(path)
    if snapshot.kind == "missing":
        return None
    data = read_ca_file(path, 8192).data
    try:
        details = json.loads(data)
        host = details["server_host"]
        if details["version"] != 1 or details["zip"] is not False or not isinstance(host, str) or not valid_host(host):
            raise ValueError("unverified client profile defaults")
    except (ValueError, KeyError, TypeError) as error:
        raise ProvisionError("client profile defaults are invalid") from error
    return host


def load_target(
    instance: Instance, roots: Roots = Roots(), configured_host: str = "", *, require_fresh_status: bool = True,
) -> Target:
    """Identify the supported legacy server, CA, CCD and Webmin client paths."""
    server, ccd = instance.server, instance.ccd_directory
    if (instance.role is not Role.SERVER or instance.config is None or server is None or ccd is None
            or instance.topology != "subnet" or server.network is None or server.network.prefixlen > 30
            or not server.device.startswith("tun") or server.protocol not in _PROTOCOLS
            or server.manual_review or instance.clients is None or not instance.clients.links_by_cn):
        raise ProvisionError("unsupported effective server settings for issuing a client")
    if (instance.running is None or instance.certificates is None
            or not instance.clients.ccd_verified or (ccd / "DEFAULT").exists()):
        raise ProvisionError("CA, CCD or runtime state cannot be verified")
    if require_fresh_status and instance.running and instance.sessions is None:
        raise ProvisionError("a fresh OpenVPN status is required")
    name = instance.config.stem
    if not valid_cn(name):
        raise ProvisionError("Webmin instance directory name is invalid")
    trusted_directory(roots.config)
    trusted_directory(ccd)
    ca = find_webmin_ca(instance, roots)
    trusted_directory(ca.index.parent)
    trusted_directory(ca.issued_dir)
    clients_root = roots.config / "clients"
    clients = clients_root / name
    for directory in (clients_root, clients):
        if snapshot_output(directory).kind != "missing":
            trusted_directory(directory)
    options = (_read_default_host(clients / _DEFAULTS), configured_host, server.bind_host, socket.gethostname())
    host = next((value for value in options if value and valid_host(value)), "")
    return Target(instance, server, ca, ccd, clients_root, clients, host)


def _leases(target: Target, roots: Roots) -> set[IPv4Address]:
    candidates = {target.ccd.parent / "ip_clients_list.txt", roots.config / "ip_clients_list.txt"}
    if target.server.pool_persist is not None:
        candidates.add(target.server.pool_persist)
    reserved: set[IPv4Address] = set()
    for path in sorted(candidates):
        if path != target.server.pool_persist and not path.exists():
            continue
        try:
            checked = _under_roots(roots.config, str(path), roots.allowed)
            data, _ = _read_text(checked)
            for row in csv.reader(data.splitlines(), strict=True, skipinitialspace=True):
                if not row:
                    continue
                if len(row) not in {2, 3} or not row[0].strip() or not row[0].isprintable():
                    raise ValueError("unverified lease entry")
                address = IPv4Address(row[1].strip())
                if address in target.network:
                    reserved.add(address)
        except (OSError, RuntimeError, ValueError, csv.Error) as error:
            raise ProvisionError("the saved address reservations are unavailable or invalid") from error
    return reserved


@dataclass(frozen=True)
class AvailableAddresses:
    first: int
    last: int
    pool: tuple[int, int] | None
    reserved: frozenset[IPv4Address]

    def accepts(self, address: IPv4Address) -> bool:
        number = int(address)
        return (self.first <= number <= self.last and address not in self.reserved
                and (self.pool is None or not self.pool[0] <= number <= self.pool[1]))

    def examples(self, limit: int = 72) -> tuple[IPv4Address, ...]:
        """Offer a bounded list. Manual entry can use any other verified address."""
        ranges = (range(self.first, self.last + 1),)
        if self.pool is not None:
            ranges = (range(self.first, min(self.last + 1, self.pool[0])),
                      range(max(self.first, self.pool[1] + 1), self.last + 1))
        choices = (IPv4Address(number) for number in chain.from_iterable(ranges))
        return tuple(islice((ip for ip in choices if ip not in self.reserved), limit))


def available_addresses(target: Target, roots: Roots = Roots()) -> AvailableAddresses:
    network = target.network
    if target.instance.running and target.instance.sessions is None:
        raise ProvisionError("a fresh OpenVPN status is required")
    assert target.instance.clients is not None
    reserved = _leases(target, roots)
    static_only = target.server.ccd_exclusive
    for client in target.instance.clients.rows:
        fixed = client.ccd.fixed_ip if client.ccd is not None else None
        live = {address for address in client.addresses if isinstance(address, IPv4Address) and address in network}
        if fixed is not None:
            reserved.add(fixed)
        elif client.ccd is not None:
            static_only = False
        if client.online and not live and fixed is None:
            raise ProvisionError("a connected client has an unverified virtual address")
        if live and (fixed is None or live != {fixed}):
            static_only = False
        reserved.update(live)
    first, last = int(network.network_address) + 2, int(network.broadcast_address) - 1
    pool = None
    if target.server.address_pool is not None:
        pool = int(target.server.address_pool[0]), int(target.server.address_pool[1])
    elif target.server.default_pool and not static_only:
        # Without a verified fixed-CCD-only deployment, keep the full implicit
        # server pool reserved. An explicit range or server nopool can free space.
        pool = first, last
    return AvailableAddresses(first, last, pool, frozenset(reserved))


def validity_options(target: Target) -> tuple[int, ...]:
    check = check_ca(target.ca.certificate)
    if check.expires is None or check.health is not CAHealth.VALID:
        return ()
    remaining = check.expires - datetime.now(timezone.utc)
    return tuple(days for days in (365, 730, 3650) if timedelta(days=days, minutes=1) <= remaining)


def validate_profile(target: Target, draft: ClientDraft) -> None:
    fields = ((draft.name, 64), (draft.branch, 120), (draft.description, 160))
    if (not draft.name.strip() or any(len(value) > limit or (value and not value.isprintable()) for value, limit in fields)
            or not valid_cn(draft.common_name) or not valid_host(draft.server_host)
            or not isinstance(draft.address, IPv4Address)):
        raise ProvisionError("invalid client profile")


def _validate_draft(target: Target, draft: ClientDraft, roots: Roots) -> None:
    validate_profile(target, draft)
    validate_routes(target, draft.routes, common_name=draft.common_name)
    if draft.validity_days not in validity_options(target):
        raise ProvisionError("invalid name, common name, endpoint, metadata or validity")
    if not available_addresses(target, roots).accepts(draft.address):
        raise ProvisionError("the fixed address is outside the available range or already used")
    assert target.instance.clients is not None
    if any(row.common_name.casefold() == draft.common_name.casefold() for row in target.instance.clients.rows):
        raise ProvisionError("the OpenVPN common name is already in use")


def _tls_material(target: Target) -> tuple[str | None, bytes | None]:
    config = target.server
    if config.tls_type is None:
        return None, None
    if config.tls_key is None:
        raise ProvisionError("the server TLS protection key is not available")
    data = read_ca_file(config.tls_key, 8192).data
    match = re.search(rb"-----BEGIN OpenVPN Static key V1-----\r?\n(?:[a-fA-F0-9]{16,64}\r?\n)+-----END OpenVPN Static key V1-----", data)
    if match is None:
        raise ProvisionError("unverified OpenVPN TLS protection key format")
    filename = "ta.key" if config.tls_type == "tls-auth" else "tls-crypt.key"
    return filename, match[0].replace(b"\r\n", b"\n") + b"\n"


def _profile_contents(
    target: Target, draft: ClientDraft, issuer: bytes, certificate: bytes, private_key: bytes,
    tls_name: str | None, tls_data: bytes | None,
) -> tuple[bytes, bytes]:
    cn, settings = draft.common_name, target.server
    lines = ["client", "dev tun", f"proto {_PROTOCOLS[settings.protocol]}",
             f"remote {draft.server_host} {settings.port}", "resolv-retry infinite", "nobind",
             "persist-key", "persist-tun", "remote-cert-tls server", "verb 3"]
    for name, value in (("auth", settings.auth), ("cipher", settings.cipher), ("data-ciphers", settings.data_ciphers)):
        if value is not None:
            if re.fullmatch(r"[a-zA-Z0-9_:-]+", value) is None:
                raise ProvisionError("unverified OpenVPN cipher or authentication setting")
            # OpenVPN clients which predate data-ciphers may ignore this option.
            optional = "setenv opt " if name == "data-ciphers" else ""
            if name == "cipher" and value.lower() == "none":
                raise ProvisionError("the server cipher is disabled")
            lines.append(f"{optional}{name} {value}")
            if name == "cipher" and settings.data_ciphers is None:
                lines.append(f"setenv opt data-ciphers-fallback {value}")
    prefix = ("\n".join(lines) + "\n").encode("ascii")
    standalone = prefix + f"ca ca.crt\ncert {cn}.crt\nkey {cn}.key\n".encode("ascii")
    inline = prefix
    for label, material in (("ca", issuer), ("cert", certificate), ("key", private_key)):
        inline += f"<{label}>\n".encode("ascii") + material + f"</{label}>\n".encode("ascii")
    if tls_name is not None and tls_data is not None and settings.tls_type is not None:
        direction = settings.tls_direction
        standalone += f"{settings.tls_type} {tls_name}{' ' + direction if direction else ''}\n".encode("ascii")
        inline += f"<{settings.tls_type}>\n".encode("ascii") + tls_data + f"</{settings.tls_type}>\n".encode("ascii")
        if direction is not None:
            inline += f"key-direction {direction}\n".encode("ascii")
    return standalone, inline


def _json(data: dict[str, object]) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _bundle_files(cn: str) -> tuple[str, ...]:
    return ("ca.crt", f"{cn}.key", f"{cn}.crt", f"{cn}.ovpn", f"{cn}-inline.ovpn", _METADATA)


def _allowed_paths(target: Target, cn: str, serial: str) -> set[Path]:
    bundle = target.clients / cn
    return {
        target.ca.index, target.ca.serial_file, target.ca.issued_dir / serial, target.ccd / cn,
        target.clients_root, target.clients, target.clients / _DEFAULTS, bundle,
        *(target.ca.index.parent / f"{cn}.{suffix}" for suffix in ("crt", "key", "csr", "pem")),
        *(bundle / file for file in (*_bundle_files(cn), "ta.key", "tls-crypt.key")),
    }


def _plan_files(
    target: Target, draft: ClientDraft, issued: IssuedClient,
    index: ManagedPathSnapshot, serial: ManagedPathSnapshot, tls_name: str | None, tls_data: bytes | None,
    *, replacing: tuple[ManagedPathSnapshot, ...] | None = None,
) -> tuple[Change, ...]:
    cn = draft.common_name
    bundle = target.clients / cn
    output: list[Change] = []

    def create(path: Path, data: bytes | None, mode: int = 0o600) -> None:
        snapshot = snapshot_output(path)
        if snapshot.kind != "missing" and (replacing is None or snapshot not in replacing):
            raise ProvisionError("a client, certificate, serial copy or CCD path already exists")
        output.append(Change(snapshot, mode, data))

    standalone, inline = _profile_contents(target, draft, issued.issuer, issued.certificate,
                                           issued.private_key, tls_name, tls_data)
    # The Webmin key files and CA index are published under the same rollback record.
    authority = target.ca.index.parent
    create(target.ca.issued_dir / issued.serial_filename, issued.certificate)
    create(authority / f"{cn}.crt", issued.certificate)
    create(authority / f"{cn}.key", issued.private_key)
    create(authority / f"{cn}.csr", issued.csr)
    create(authority / f"{cn}.pem", issued.certificate + issued.private_key)
    assert index.mode is not None and serial.mode is not None
    output.extend((Change(index, index.mode, issued.index), Change(serial, serial.mode, issued.next_serial)))

    for path in (target.clients_root, target.clients):
        snapshot = snapshot_output(path)
        if snapshot.kind == "missing":
            output.append(Change(snapshot, 0o700, None))
        else:
            trusted_directory(path)
    if replacing is not None and snapshot_output(bundle).kind != "missing":
        trusted_directory(bundle)
    else:
        create(bundle, None, 0o700)
    metadata = _json({
        "version": 1, "name": draft.name, "common_name": cn, "branch": draft.branch,
        "description": draft.description, "fixed_ip": str(draft.address), "serial": issued.serial,
        "validity_days": draft.validity_days, "server_host": draft.server_host, "zip": False,
    })
    for name, data in zip(_bundle_files(cn), (issued.issuer, issued.private_key, issued.certificate,
                                              standalone, inline, metadata), strict=True):
        create(bundle / name, data)
    if tls_name and tls_data:
        create(bundle / tls_name, tls_data)
    if replacing is not None:
        # A renewal never schedules the CCD or instance defaults for writing.
        return tuple(output)
    defaults = target.clients / _DEFAULTS
    previous = snapshot_output(defaults)
    output.append(Change(previous, 0o600, _json({"version": 1, "server_host": draft.server_host, "zip": False})))
    # ccd-exclusive makes this last publish step the point at which the new client can use the tunnel.
    ccd_text = f"ifconfig-push {draft.address} {target.network.netmask}\n" + render_ccd_routes(draft.routes)
    create(target.ccd / cn, ccd_text.encode("ascii"), 0o644)
    return tuple(output)


def add_client(
    target: Target, draft: ClientDraft, *, roots: Roots = Roots(), passphrase: str = "",
    refresh: Callable[[str, Roots], Instance] = inspect_named_instance,
) -> IssuanceResult:
    """Revalidate the selected server and addresses under the CA writer lock, sign, then commit."""
    _validate_draft(target, draft, roots)
    unit = target.instance.unit

    def current_target() -> Target:
        fresh = load_target(refresh(unit, roots), roots)
        if fresh.ca != target.ca or fresh.server != target.server or fresh.ccd != target.ccd or fresh.clients != target.clients:
            raise ProvisionError("the instance or CA changed after the initial review")
        _validate_draft(fresh, draft, roots)
        return fresh

    with issuance_lock(target.ca):
        if load_pending(target.ca) is not None:
            raise ProvisionError("this CA has a previous issuance awaiting recovery")
        current_target()
        index, serial = read_ca_file(target.ca.index), read_ca_file(target.ca.serial_file, 128)
        issuer = read_ca_file(target.ca.certificate, 256 * 1024)
        defaults = snapshot_output(target.clients / _DEFAULTS)
        tls_name, tls_data = _tls_material(target)
        touch_runtime_operation()
        with tempfile.TemporaryDirectory(prefix="sysapps-openvpn-issue-") as directory:
            signed = issue_staged(target.ca, Path(directory), draft.common_name, draft.validity_days,
                                  index, serial, passphrase)
            touch_runtime_operation()
            fresh = current_target()
            if (read_ca_file(target.ca.certificate, 256 * 1024) != issuer or
                    snapshot_output(target.clients / _DEFAULTS) != defaults or _tls_material(target) != (tls_name, tls_data)):
                raise ProvisionError("CA, profile defaults or TLS protection changed during signing")
            changes = _plan_files(fresh, draft, signed, index, serial, tls_name, tls_data)
            commit_issuance(target.ca, unit, draft.common_name, signed.serial_filename, changes)
    folder = target.clients / draft.common_name
    return IssuanceResult(draft, folder / f"{draft.common_name}.ovpn", folder / f"{draft.common_name}-inline.ovpn", signed.serial)


def recover_client(target: Target, pending: PendingIssuance, typed_cn: str) -> None:
    """Restore only the recorded files for this instance after exactly matching CN."""
    if pending.unit != target.instance.unit:
        raise ProvisionError("recover this issuance from its original VPN instance")
    if pending.renewal:
        raise ProvisionError("use the dedicated renewal recovery")
    replaceable = {target.ca.index, target.ca.serial_file, target.clients / _DEFAULTS}
    if any(change.before.kind != "missing" and change.before.path not in replaceable for change in pending.changes):
        raise ProvisionError("recovery attempts to overwrite existing client material")
    recover_issuance(target.ca, pending, typed_cn, _allowed_paths(target, pending.common_name, pending.serial_filename))


def client_metadata(instance: Instance, common_name: str, roots: Roots = Roots()) -> tuple[str, str, str] | None:
    """Read optional local display information without accessing the client's keys or profile."""
    if not valid_cn(common_name) or instance.config is None or not valid_cn(instance.config.stem):
        return None
    path = roots.config / "clients" / instance.config.stem / common_name / _METADATA
    try:
        data = read_ca_file(path, 8192).data
        value = json.loads(data)
        fields = value["name"], value["branch"], value["description"]
        if value["version"] == 1 and value["common_name"] == common_name and all(
            isinstance(part, str) and len(part) <= 160 and (not part or part.isprintable()) for part in fields
        ):
            return fields
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        pass
    return None
