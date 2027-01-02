"""Create a new server and its dedicated OpenSSL CA for the existing client backend."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
import json
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import psutil

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file, restore_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .client_provision import valid_host
from .inventory import Roots, inspect_inventory
from .issuance_files import Change, openvpn_file_lock, snapshot_output, trusted_directory


CA_YEARS = (5, 10, 15, 20)
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,40}")
_PRIVATE_NETWORKS = tuple(IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class ServerSetupError(ValueError):
    """The new server cannot be created using the approved settings."""


@dataclass(frozen=True)
class ServerDraft:
    name: str
    network: IPv4Network
    remote: str
    bind_address: IPv4Address = IPv4Address("0.0.0.0")
    port: int = 1194
    ca_years: int = 10
    automatic_renewal: bool = True

    @property
    def unit(self) -> str:
        return f"openvpn@{self.name}.service"


@dataclass(frozen=True)
class ServerPlan:
    draft: ServerDraft
    roots: Roots
    ca_expires: datetime
    before: tuple[ManagedPathSnapshot, ...] = field(repr=False)

    @property
    def config(self) -> Path:
        return self.roots.config / f"{self.draft.name}.conf"


def valid_server_name(value: str) -> bool:
    return _NAME.fullmatch(value) is not None


def validate_draft(draft: ServerDraft) -> None:
    if (not valid_server_name(draft.name) or not valid_host(draft.remote)
            or type(draft.port) is not int or not 1 <= draft.port <= 65535
            or type(draft.ca_years) is not int or draft.ca_years not in CA_YEARS
            or type(draft.automatic_renewal) is not bool
            or not isinstance(draft.network, IPv4Network)
            or not any(draft.network.subnet_of(network) for network in _PRIVATE_NETWORKS)
            or not 16 <= draft.network.prefixlen <= 29
            or draft.network.is_loopback or draft.network.is_link_local
            or draft.network.is_multicast or draft.network.network_address.is_unspecified
            or not isinstance(draft.bind_address, IPv4Address) or draft.bind_address.is_multicast):
        raise ServerSetupError("invalid server name, private IPv4 subnet, endpoint, port or CA duration")


def _paths(draft: ServerDraft, roots: Roots) -> tuple[Path, ...]:
    root = roots.config
    return (root / "keys" / draft.name, root / "servers" / draft.name,
            root / "clients" / draft.name, root / f"openvpn-ssl-{draft.name}.cnf",
            root / f"{draft.name}.conf", root / "server" / f"{draft.name}.conf",
            root / "client" / f"{draft.name}.conf")


def review_server(draft: ServerDraft, roots: Roots = Roots()) -> ServerPlan:
    """Check all destinations and fix the requested CA expiry for confirmation."""
    validate_draft(draft)
    if (not roots.config.is_absolute() or any(c in str(roots.config) for c in '\n\r"$')):
        raise ServerSetupError("unsupported OpenVPN root")
    trusted_directory(roots.config)
    for shared in (roots.config / "keys", roots.config / "servers", roots.config / "clients"):
        if snapshot_output(shared).kind != "missing":
            trusted_directory(shared)
    before = tuple(snapshot_output(path) for path in _paths(draft, roots))
    if any(row.kind != "missing" for row in before):
        raise ServerSetupError("the instance, CA or client directory already exists")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        expires = now.replace(year=now.year + draft.ca_years)
    except ValueError:
        expires = now.replace(year=now.year + draft.ca_years, day=28)
    return ServerPlan(draft, roots, expires, before)


def check_server_environment(plan: ServerPlan) -> None:
    """Reject interface/subnet/port conflicts and require the installed distro template."""
    draft = plan.draft
    service = c_service("openvpn", draft.name)
    if not service.ok or service.running():
        raise ServerSetupError("the OpenVPN service template is unavailable or the instance is running")
    addresses = psutil.net_if_addrs()
    local = {IPv4Address("0.0.0.0")}
    for entries in addresses.values():
        for row in entries:
            if row.family == socket.AF_INET:
                address = IPv4Address(row.address)
                local.add(address)
                if row.netmask and draft.network.overlaps(IPv4Network(f"{address}/{row.netmask}", strict=False)):
                    raise ServerSetupError("the VPN subnet overlaps a local interface")
    if draft.bind_address not in local:
        raise ServerSetupError("the listening address is not local")
    for instance in inspect_inventory(plan.roots).instances:
        if instance.server and instance.server.network and draft.network.overlaps(instance.server.network):
            raise ServerSetupError("the VPN subnet overlaps another OpenVPN server")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((str(draft.bind_address), draft.port))
    except OSError as error:
        raise ServerSetupError("the UDP port is unavailable") from error


def _private(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def _materials(plan: ServerPlan) -> tuple[Change, ...]:
    """Generate a dedicated CA, server identity, CRL, config and client defaults."""
    draft, root = plan.draft, plan.roots.config
    now = datetime.now(timezone.utc).replace(microsecond=0)
    if now + timedelta(minutes=5) >= plan.ca_expires:
        raise ServerSetupError("the confirmed creation plan has expired")
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, draft.name + " CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
          .not_valid_after(plan.ca_expires).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, None, None), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    touch_runtime_operation()
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_cn = draft.name + "-server"
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_cn)])
    server = (x509.CertificateBuilder().subject_name(server_name).issuer_name(ca.subject)
              .public_key(server_key.public_key()).serial_number(0x1000)
              .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1095))
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
              .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, None, None), True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
              .sign(ca_key, hashes.SHA256()))
    ca.verify_directly_issued_by(ca)
    server.verify_directly_issued_by(ca)
    crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
           .last_update(now - timedelta(minutes=1)).next_update(now + timedelta(days=30))
           .add_extension(x509.CRLNumber(1), False).sign(ca_key, hashes.SHA256()))
    authority = root / "keys" / draft.name
    state = root / "servers" / draft.name
    clients = root / "clients" / draft.name
    changes: list[Change] = []

    def add(path: Path, data: bytes | None, mode: int = 0o600) -> None:
        before = snapshot_output(path)
        if before.kind != "missing":
            raise ServerSetupError("a destination appeared during preparation")
        changes.append(Change(before, mode, data))

    for shared in (root / "keys", root / "servers", root / "clients"):
        if snapshot_output(shared).kind == "missing":
            add(shared, None, 0o700)
    for directory in (authority, authority / "issued", state, state / "ccd", clients):
        add(directory, None, 0o700)
    for name, data in (
        ("ca.key", _private(ca_key)), ("ca.crt", ca.public_bytes(serialization.Encoding.PEM)),
        ("server.key", _private(server_key)), ("server.crt", server.public_bytes(serialization.Encoding.PEM)),
        ("index.txt", f"V\t{server.not_valid_after_utc:%y%m%d%H%M%SZ}\t\t1000\tunknown\t/CN={server_cn}\n".encode("ascii")),
        ("serial", b"1001\n"), ("index.txt.attr", b"unique_subject = no\n"),
        ("crlnumber", b"02\n"), ("crl.pem", crl.public_bytes(serialization.Encoding.PEM)),
        ("ta.key", b"-----BEGIN OpenVPN Static key V1-----\n"
         + b"\n".join(secrets.token_hex(16).encode("ascii") for _ in range(16))
         + b"\n-----END OpenVPN Static key V1-----\n"),
    ):
        add(authority / name, data)
    binding = {
        "version": 1, "instance": draft.name,
        "ca_sha256": hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest(),
        "server_sha256": hashlib.sha256(server.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }
    add(authority / ".sysapps-authority.json", (json.dumps(binding) + "\n").encode("ascii"))
    from .maintenance import MaintenancePolicy, POLICY_FILE, policy_bytes
    add(authority / POLICY_FILE, policy_bytes(MaintenancePolicy(draft.automatic_renewal, draft.automatic_renewal)))
    profile = ("[ca]\ndefault_ca = CA_default\n[CA_default]\n"
               f'dir = "{authority}"\n'
               "certificate = $dir/ca.crt\nprivate_key = $dir/ca.key\ndatabase = $dir/index.txt\n"
               "serial = $dir/serial\nnew_certs_dir = $dir/issued\ncrlnumber = $dir/crlnumber\n"
               "default_crl_days = 30\ndefault_md = sha256\ndefault_days = 365\n"
               "unique_subject = no\npolicy = policy_client\n[policy_client]\ncommonName = supplied\n")
    add(root / f"openvpn-ssl-{draft.name}.cnf", profile.encode("utf-8"))
    add(clients / ".sysapps-client-defaults.json",
        (json.dumps({"version": 1, "server_host": draft.remote, "zip": False}) + "\n").encode("utf-8"))
    add(state / "server.log", b"")
    path = lambda value: shlex.quote(str(value))
    config = (
        f"# SysApps server {draft.name}\n"
        f"local {draft.bind_address}\nport {draft.port}\nproto udp4\ndev tun\ntopology subnet\n"
        f"server {draft.network.network_address} {draft.network.netmask} nopool\n"
        f"ca {path(authority / 'ca.crt')}\ncert {path(authority / 'server.crt')}\n"
        f"key {path(authority / 'server.key')}\ndh none\ncrl-verify {path(authority / 'crl.pem')}\n"
        f"tls-auth {path(authority / 'ta.key')} 0\nauth SHA256\ncipher AES-256-GCM\n"
        "data-ciphers AES-256-GCM:AES-128-GCM\ntls-version-min 1.2\n"
        f"client-config-dir {path(state / 'ccd')}\nccd-exclusive\n"
        f"status {path(state / 'status.log')} 5\nstatus-version 3\n"
        f"log-append {path(state / 'server.log')}\n"
        f"management {path(state / 'management.sock')} unix\nmanagement-client-user root\n"
        "keepalive 10 60\npersist-key\npersist-tun\nverb 3\n"
    )
    add(plan.config, config.encode("utf-8"))
    return tuple(changes)


def create_server(plan: ServerPlan) -> Path:
    """Publish a new, stopped server, with guarded rollback of files created by this call."""
    with openvpn_file_lock(plan.roots.config, initialization=True):
        current = review_server(plan.draft, plan.roots)
        if current.before != plan.before:
            raise ServerSetupError("the reviewed destinations changed")
        check_server_environment(plan)
        changes = _materials(plan)
        check_server_environment(plan)
        if any(snapshot_output(change.before.path) != change.before for change in changes):
            raise ServerSetupError("a destination changed before creation")
        written: list[Change] = []
        try:
            for change in changes:
                written.append(change)
                if change.data is None:
                    ensure_managed_directory(change.before.path, mode=change.mode)
                else:
                    ensure_managed_file(change.before.path, change.data, mode=change.mode)
                touch_runtime_operation()
        except BaseException:
            for change in reversed(written):
                current = snapshot_output(change.before.path)
                if current.kind == "missing":
                    continue
                if (current.uid != os.geteuid() or current.mode != change.mode
                        or current.kind != ("directory" if change.data is None else "file")
                        or (change.data is not None and current.data != change.data)):
                    raise ServerSetupError("creation rollback requires review of changed files")
                restore_managed_path(change.before)
            raise
    return plan.config
