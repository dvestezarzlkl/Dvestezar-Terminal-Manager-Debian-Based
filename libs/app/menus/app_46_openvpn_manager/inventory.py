"""Read the locally configured OpenVPN instances through JBLibs systemd discovery."""

from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv4Network, IPv6Network
from itertools import islice
import os
from pathlib import Path
import re
import shlex
import shutil
import stat

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from libs.JBLibs.helper import haveSystemd
from libs.JBLibs.systemdService import c_service, c_service_status

from .client_inventory import (
    CCDProfile, CertificateRecord, CertificateState, ClientOverview, Connection,
    certificate_records, client_overview, connections_from_status,
)


class Role(Enum):
    SERVER = "server"
    CLIENT = "client"
    UNKNOWN = "unknown"


class Issue(Enum):
    SYSTEMD_UNAVAILABLE = "systemd-unavailable"
    UNIT_UNVERIFIED = "unit-unverified"
    UNIT_FAILED = "unit-failed"
    START_UNVERIFIED = "start-unverified"
    UNSAFE_PATH = "unsafe-path"
    CONFIG_UNREADABLE = "config-unreadable"
    CONFIG_UNSUPPORTED = "config-unsupported"
    TOPOLOGY_UNVERIFIED = "topology-unverified"
    CCD_UNVERIFIED = "ccd-unverified"
    CCD_CONFLICT = "ccd-conflict"
    CA_UNVERIFIED = "ca-unverified"
    STATUS_UNVERIFIED = "status-unverified"
    LOG_UNAVAILABLE = "log-unavailable"


@dataclass(frozen=True)
class Roots:
    config: Path = Path("/etc/openvpn")
    state: Path = Path("/run/openvpn")
    logs: Path = Path("/var/log/openvpn")
    legacy_init: Path = Path("/etc/init.d/openvpn")
    runtime_roots: tuple[Path, ...] = (Path("/run/openvpn-server"), Path("/run/openvpn-client"), Path("/var/lib/openvpn"))

    @property
    def allowed(self) -> tuple[Path, ...]:
        return self.config, self.state, self.logs, *self.runtime_roots


@dataclass(frozen=True)
class StartupLayout:
    binary: bool
    directories: tuple[tuple[Path, bool], ...]
    legacy_init: bool
    unit_files: tuple[str, ...]
    config_files: tuple[Path, ...]
    ca_profiles: tuple[Path, ...]
    systemd_available: bool


@dataclass(frozen=True)
class CertificateCounts:
    valid: int
    expired: int
    revoked: int


@dataclass(frozen=True)
class CCDCounts:
    profiles: int
    fixed_ips: int
    iroutes: int
    pushes: int
    duplicate_ips: int


class CAHealth(Enum):
    VALID = "valid"
    OUTSIDE_VALIDITY = "outside-validity"
    NOT_CA = "not-ca"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class CACheck:
    health: CAHealth
    expires: datetime | None = None


@dataclass(frozen=True)
class ServerSettings:
    """Effective settings needed for a client profile and IPv4 reservation."""

    network: IPv4Network | None
    device: str
    protocol: str
    port: int
    bind_host: str | None
    ccd_exclusive: bool
    default_pool: bool
    address_pool: tuple[IPv4Address, IPv4Address] | None
    pool_persist: Path | None
    auth: str | None
    cipher: str | None
    data_ciphers: str | None
    tls_type: str | None
    tls_key: Path | None
    tls_direction: str | None
    manual_review: bool
    crl: Path | None
    management: tuple[str, ...]
    server_certificate: Path | None
    server_key: Path | None
    dh_parameters: Path | None = None
    network_v6: IPv6Network | None = None


@dataclass(frozen=True)
class Instance:
    unit: str
    running: bool | None
    role: Role = Role.UNKNOWN
    config: Path | None = None
    working_directory: Path | None = None
    topology: str | None = None
    ccd_directory: Path | None = None
    ca_index: Path | None = None
    status_file: Path | None = None
    log_file: Path | None = None
    ccd: CCDCounts | None = None
    certificates: CertificateCounts | None = None
    sessions: int | None = None
    issues: tuple[Issue, ...] = ()
    clients: ClientOverview | None = None
    ca_certificate: Path | None = None
    server: ServerSettings | None = None
    pid: int = 0
    status_at: datetime | None = None
    status_stale: bool = False


@dataclass(frozen=True)
class Inventory:
    layout: StartupLayout
    instances: tuple[Instance, ...]


_MAX_TEXT = 2 * 1024 * 1024
_MAX_ENTRIES = 2048
_UNIT = re.compile(r"openvpn(?:[-@][a-zA-Z0-9_.@-]*)?\.service")
_STATUS_START = re.compile(r"\{\s*path=([^;]+?)\s*;\s*argv\[\]=(.+?)\s+;\s", re.S)
_TOPOLOGIES = frozenset({"subnet", "net30", "p2p"})
_ARGS = frozenset({
    "cd", "config", "client", "mode", "server", "server-ipv6", "server-bridge", "topology",
    "client-config-dir", "ccd-exclusive", "ca", "status", "status-version", "log", "log-append",
    "ifconfig-push", "iroute", "push", "cert", "username-as-common-name", "x509-username-field",
    "dev", "dev-type", "local", "proto", "port", "lport", "ifconfig",
    "ifconfig-pool", "ifconfig-pool-persist", "client-connect", "client-disconnect",
    "auth-user-pass-verify", "plugin", "tls-verify", "verify-client-cert",
    "client-cert-not-required", "auth", "cipher", "data-ciphers", "ncp-ciphers",
    "data-ciphers-fallback", "tls-auth", "tls-crypt", "tls-crypt-v2", "key-direction",
    "compress", "comp-lzo", "auth-gen-token", "crl-verify", "management", "management-client",
    "key", "chroot", "dh", "route",
})


def _under_roots(directory: Path, argument: str, allowed: tuple[Path, ...]) -> Path:
    """Resolve a declared path and reject traversal, placeholders and escaping symlinks."""
    path = Path(argument)
    if not argument or len(argument) > 1024 or not argument.isprintable() or (
        ".." in path.parts or "$" in argument or "%" in argument
    ):
        raise ValueError("unsafe OpenVPN path")
    resolved = (directory / path).resolve()
    if not any(resolved.is_relative_to(root.resolve()) for root in allowed):
        raise ValueError("OpenVPN path outside the inventory roots")
    return resolved


def _read_text(path: Path, limit: int = _MAX_TEXT) -> tuple[str, float]:
    """Read bounded ordinary text. Opening a FIFO or following a final symlink is unsafe."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise ValueError("not a bounded regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("OpenVPN inventory file exceeds the read limit")
    return data.decode("utf-8"), metadata.st_mtime


def _config_options(text: str) -> list[tuple[str, tuple[str, ...]]]:
    """Extract inventory directives in order and skip inline credential sections."""
    options: list[tuple[str, tuple[str, ...]]] = []
    inline: str | None = None
    for line in text.splitlines():
        content = line.strip()
        if inline:
            if content == f"</{inline}>":
                inline = None
            continue
        tag = re.fullmatch(r"<([a-zA-Z0-9_-]+)>", content)
        if tag:
            inline = tag[1]
            if inline in {"tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify"}:
                options.append((inline, ("[inline]",)))
            continue
        if not content or content[0] in "#;":
            continue
        option = content.split(None, 1)[0].removeprefix("--")
        if option in _ARGS:
            words = shlex.split(content, comments=True)
            params = tuple(word for word in words[1:] if word)
            options.append((option, params))
    if inline:
        raise ValueError("unterminated OpenVPN inline section")
    return options


def _cli_options(command: str) -> list[tuple[str, tuple[str, ...]]]:
    match = _STATUS_START.match(command.strip())
    if not match or Path(match[1].strip()).name != "openvpn":
        raise ValueError("unit does not expose a direct OpenVPN process")
    words = shlex.split(match[2])
    if not words or Path(words[0]).name != "openvpn" or len(re.findall(r"\{\s*path=", command)) != 1:
        raise ValueError("ambiguous OpenVPN invocation")
    options: list[tuple[str, tuple[str, ...]]] = []
    start: int | None = None
    for index in range(1, len(words) + 1):
        if index < len(words) and not words[index].startswith("--"):
            continue
        if start is not None:
            name = words[start][2:]
            if name in _ARGS:
                options.append((name, tuple(words[start + 1:index])))
        start = index
    return options


def _operand(options: dict[str, tuple[str, ...]], name: str) -> str | None:
    params = options.get(name)
    if params is None:
        return None
    if not params:
        raise ValueError("missing OpenVPN directive value")
    return params[0]


def _public_certificate(path: Path) -> x509.Certificate:
    if path.suffix.lower() not in {".pem", ".crt", ".cer"}:
        raise ValueError("unverified public certificate path")
    data, _ = _read_text(path, limit=256 * 1024)
    if "PRIVATE KEY" in data:
        raise ValueError("private material in certificate file")
    certs = x509.load_pem_x509_certificates(data.encode("ascii"))
    if len(certs) != 1:
        raise ValueError("expected one public certificate")
    return certs[0]


def check_ca(path: Path | None, now: datetime | None = None) -> CACheck:
    """Check the configured public CA certificate's constraints and validity window."""
    if path is None:
        return CACheck(CAHealth.UNVERIFIED)
    instant = now or datetime.now(timezone.utc)
    try:
        certificate = _public_certificate(path)
        ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
    except (OSError, ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        return CACheck(CAHealth.UNVERIFIED)
    expiry = certificate.not_valid_after_utc
    if not ca.ca:
        return CACheck(CAHealth.NOT_CA, expiry)
    if not certificate.not_valid_before_utc <= instant < expiry:
        return CACheck(CAHealth.OUTSIDE_VALIDITY, expiry)
    return CACheck(CAHealth.VALID, expiry)


def _ccd_inventory(
    directory: Path, network: IPv4Network | None, topology: str | None,
) -> tuple[CCDCounts, tuple[CCDProfile, ...]]:
    files = list(islice(directory.iterdir(), _MAX_ENTRIES + 1))
    retired = directory / ".sysapps-removed"
    if retired in files:
        if retired.is_symlink() or not retired.is_dir():
            raise ValueError("unverified reserved CCD directory")
        files.extend(islice(retired.iterdir(), _MAX_ENTRIES + 1))
    if len(files) > _MAX_ENTRIES:
        raise ValueError("CCD listing exceeds the inventory limit")
    profiles: list[CCDProfile] = []
    names: set[str] = set()
    for file in files:
        if file.name == "DEFAULT" or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*", file.name):
            continue
        if file.name in names or file.is_symlink():
            raise ValueError("duplicate or symbolic CCD entry")
        names.add(file.name)
        safe = _under_roots(file.parent, file.name, (file.parent,))
        if safe.suffix.lower() in {".key", ".pem", ".p12", ".ovpn", ".crt"}:
            raise ValueError("unexpected file in CCD")
        text, _ = _read_text(safe, limit=32 * 1024)
        routes = pushes = 0
        static_ip: IPv4Address | None = None
        for option, args in _config_options(text):
            if option == "ifconfig-push":
                if static_ip or not network or topology not in _TOPOLOGIES or len(args) not in {2, 3}:
                    raise ValueError("unverified CCD address")
                static_ip = IPv4Address(args[0])
                operand = IPv4Address(args[1])
                if static_ip not in network or static_ip in {network.network_address, network.broadcast_address}:
                    raise ValueError("CCD address outside the server pool")
                if topology == "subnet" and operand != network.netmask:
                    raise ValueError("CCD netmask differs from the server network")
                if topology != "subnet" and (operand not in network or operand == static_ip):
                    raise ValueError("unverified CCD peer")
                if topology == "net30" and {static_ip, operand} != set(IPv4Network(f"{static_ip}/30", strict=False).hosts()):
                    raise ValueError("CCD pair does not match net30")
            elif option == "iroute":
                if len(args) not in {1, 2}:
                    raise ValueError("invalid CCD iroute")
                IPv4Network(f"{args[0]}/{args[1] if len(args) == 2 else '32'}")
                routes += 1
            elif option == "push":
                if not args:
                    raise ValueError("invalid CCD push")
                pushes += 1
            elif option in {"config", "cd"}:
                raise ValueError("unverified CCD include")
        profiles.append(CCDProfile(file, static_ip, routes, pushes, file.parent == retired))
    addresses = Counter(row.fixed_ip for row in profiles if row.fixed_ip is not None)
    counts = CCDCounts(
        sum(not row.removed for row in profiles), sum(addresses.values()),
        sum(row.routes for row in profiles if not row.removed),
        sum(row.pushes for row in profiles if not row.removed), sum(count > 1 for count in addresses.values()),
    )
    return counts, tuple(profiles)


def inspect_instance(unit: str, status: c_service_status | None, roots: Roots, now: datetime) -> Instance:
    """Inspect one effective direct OpenVPN invocation and its read-only inventory."""
    if status is None or status.LoadState != "loaded":
        return Instance(unit, None, issues=(Issue.UNIT_UNVERIFIED,))
    running = status.ActiveState == "active" and status.SubState == "running"
    if status.ActiveState == "failed" and not status.ExecStart:
        return Instance(unit, False, issues=(Issue.UNIT_FAILED,))
    cwd = Path(status.WorkingDirectory or "/")
    try:
        if status.RootDirectory not in {"", "/"} or not cwd.is_absolute():
            raise ValueError("unverified service root")
        cli = _cli_options(status.ExecStart)
    except ValueError:
        return Instance(unit, running, issues=(Issue.START_UNVERIFIED,))

    try:
        # CLI --cd is applied before opening a relative --config in the packaged units.
        cli_names = [option for option, _ in cli]
        if cli_names.count("config") != 1 or cli_names.count("cd") > 1 or (
            "cd" in cli_names and cli_names.index("cd") > cli_names.index("config")
        ):
            raise ValueError("unverified configuration or cwd")
        cli_values = dict(cli)
        if (directory := _operand(cli_values, "cd")) is not None:
            cwd = _under_roots(cwd, directory, roots.allowed)
        config = _under_roots(cwd, _operand(cli_values, "config") or "", (roots.config,))
        if config.suffix != ".conf":
            raise ValueError("unexpected OpenVPN configuration type")
    except (OSError, RuntimeError, ValueError):
        return Instance(unit, running, issues=(Issue.UNSAFE_PATH,))

    try:
        content, _ = _read_text(config)
    except (OSError, ValueError):
        return Instance(unit, running, config=config, working_directory=cwd, issues=(Issue.CONFIG_UNREADABLE,))
    try:
        declared = _config_options(content)
        if any(name == "config" for name, _ in declared) or sum(name == "cd" for name, _ in declared) > 1:
            raise ValueError("unverified nested configuration")
        if (directory := _operand(dict(declared), "cd")) is not None:
            cwd = _under_roots(cwd, directory, roots.allowed)
        # Later command-line directives can override values from the config file.
        merged: dict[str, tuple[str, ...]] = {}
        for name, params in cli:
            if name == "config":
                merged.update(declared)
            elif name != "cd":
                merged[name] = params
        # Ambiguous management or CRL directives disable lifecycle actions only.
        directives = [name for name, _ in (*cli, *declared)]
        for option in ("management", "crl-verify"):
            if directives.count(option) > 1:
                merged.pop(option, None)
        return _inspect_paths(unit, running, config, cwd, merged, roots, now, status.ActiveState == "failed",
                              status.MainPID if running else 0)
    except (OSError, RuntimeError, ValueError):
        return Instance(unit, running, config=config, working_directory=cwd, issues=(Issue.CONFIG_UNSUPPORTED,))


def _server_settings(
    merged: dict[str, tuple[str, ...]], cwd: Path, roots: Roots, network: IPv4Network | None,
) -> ServerSettings:
    protocol = _operand(merged, "proto") or "udp"
    port = int(_operand(merged, "lport") or _operand(merged, "port") or "1194")
    if not 1 <= port <= 65535:
        raise ValueError("unverified OpenVPN port")
    dev = _operand(merged, "dev") or ""
    if not dev:
        dev = _operand(merged, "dev-type") or ""
    needs_review = (
        any(name in merged for name in (
            "client-connect", "auth-user-pass-verify", "plugin", "tls-verify",
            "client-cert-not-required", "tls-crypt-v2", "ifconfig",
        ))
        or merged.get("verify-client-cert", ("require",)) != ("require",)
        or merged.get("compress", ("no",)) != ("no",)
        or merged.get("comp-lzo", ("no",)) != ("no",)
    )
    if "lport" in merged and "port" in merged and merged["lport"] != merged["port"]:
        needs_review = True

    pool = None
    if "ifconfig-pool" in merged:
        args = merged["ifconfig-pool"]
        if len(args) not in {2, 3} or network is None:
            raise ValueError("unverified OpenVPN IP pool")
        first, last = IPv4Address(args[0]), IPv4Address(args[1])
        if first not in network or last not in network or first > last:
            raise ValueError("unverified OpenVPN IP pool")
        if len(args) == 3 and IPv4Address(args[2]) != network.netmask:
            raise ValueError("unverified OpenVPN IP pool netmask")
        pool = first, last
    pool_path = _operand(merged, "ifconfig-pool-persist")
    pool_persist = _under_roots(cwd, pool_path, roots.allowed) if pool_path else None

    tls_type = "tls-crypt" if "tls-crypt" in merged else "tls-auth" if "tls-auth" in merged else None
    tls_key = None
    tls_direction = None
    if tls_type is not None:
        tls_args = merged[tls_type]
        # Private inline server material is not extracted by inventory.
        if not tls_args or tls_args[0] == "[inline]" or {"tls-auth", "tls-crypt"} <= merged.keys():
            needs_review = True
        else:
            tls_key = _under_roots(cwd, tls_args[0], (roots.config,))
        if tls_type == "tls-auth":
            direction = tls_args[1] if len(tls_args) == 2 else _operand(merged, "key-direction")
            if direction in {"0", "1"}:
                tls_direction = "1" if direction == "0" else "0"
            elif direction is not None or len(tls_args) > 2:
                needs_review = True
        elif len(tls_args) != 1:
            needs_review = True
    def file_option(name: str) -> Path | None:
        values = merged.get(name, ())
        if len(values) != 1 or values[0] == "[inline]":
            return None
        try:
            return _under_roots(cwd, values[0], (roots.config,))
        except (OSError, RuntimeError, ValueError):
            return None

    args = merged.get("server", ())
    return ServerSettings(
        network=network, device=dev, protocol=protocol, port=port, bind_host=_operand(merged, "local"),
        ccd_exclusive="ccd-exclusive" in merged, default_pool="nopool" not in args[2:],
        address_pool=pool, pool_persist=pool_persist, auth=_operand(merged, "auth"),
        cipher=_operand(merged, "cipher"), data_ciphers=_operand(merged, "data-ciphers") or _operand(merged, "ncp-ciphers"),
        tls_type=tls_type, tls_key=tls_key, tls_direction=tls_direction, manual_review=needs_review,
        crl=None if "chroot" in merged else file_option("crl-verify"),
        management=() if "management-client" in merged else merged.get("management", ()),
        server_certificate=file_option("cert"), server_key=file_option("key"),
        dh_parameters=None if merged.get("dh") == ("none",) else file_option("dh"),
        network_v6=IPv6Network(merged["server-ipv6"][0]) if merged.get("server-ipv6") else None,
    )


def _inspect_paths(
    unit: str, running: bool, config: Path, cwd: Path,
    merged: dict[str, tuple[str, ...]], roots: Roots, now: datetime, failed: bool, pid: int = 0,
) -> Instance:
    issues: list[Issue] = [Issue.UNIT_FAILED] if failed else []
    server = bool({"server", "server-ipv6", "server-bridge"} & merged.keys()) or merged.get("mode") == ("server",)
    client = "client" in merged
    role = Role.UNKNOWN if server == client else (Role.SERVER if server else Role.CLIENT)
    if role is Role.UNKNOWN:
        issues.append(Issue.CONFIG_UNSUPPORTED)
    topology = _operand(merged, "topology")
    network: IPv4Network | None = None
    if (server_network := merged.get("server")) and len(server_network) >= 2:
        network = IPv4Network(f"{server_network[0]}/{server_network[1]}")
    if role is Role.SERVER and (topology not in _TOPOLOGIES or network is None):
        issues.append(Issue.TOPOLOGY_UNVERIFIED)

    result_paths: dict[str, Path] = {}
    for directive in ("client-config-dir", "ca", "cert", "status", "log", "log-append"):
        try:
            if (argument := _operand(merged, directive)) is not None and argument != "[inline]":
                result_paths[directive] = _under_roots(cwd, argument, roots.allowed)
        except (OSError, RuntimeError, ValueError):
            issues.append(Issue.UNSAFE_PATH)
    ccd_directory = result_paths.get("client-config-dir")
    ccd = None
    profiles: tuple[CCDProfile, ...] | None = None if "client-config-dir" in merged else ()
    if ccd_directory is not None:
        try:
            ccd, profiles = _ccd_inventory(ccd_directory, network, topology)
            if ccd.duplicate_ips:
                issues.append(Issue.CCD_CONFLICT)
        except (OSError, ValueError, RuntimeError):
            issues.append(Issue.CCD_UNVERIFIED)
    elif "ccd-exclusive" in merged:
        profiles = None
        issues.append(Issue.CCD_UNVERIFIED)

    ca_index = None
    certificates = None
    records: tuple[CertificateRecord, ...] | None = None
    ca = result_paths.get("ca")
    if role is Role.SERVER:
        try:
            if ca is None or not ca.is_file():
                raise ValueError("no locally verified CA file")
            ca_index = _under_roots(ca.parent, "index.txt", (roots.config,))
            records = certificate_records(_read_text(ca_index)[0], now)
            counts = Counter(record.state for record in records)
            certificates = CertificateCounts(
                counts[CertificateState.VALID], counts[CertificateState.EXPIRED],
                counts[CertificateState.REVOKED],
            )
        except (OSError, ValueError, RuntimeError):
            issues.append(Issue.CA_UNVERIFIED)

    status_file = result_paths.get("status")
    status_at = None
    status_stale = False
    connections: tuple[Connection, ...] | None = None
    if role is Role.SERVER and running:
        try:
            if status_file is None:
                raise ValueError("status file not configured")
            interval = int(merged["status"][1]) if len(merged.get("status", ())) > 1 else 60
            content, mtime = _read_text(status_file)
            age = now.timestamp() - mtime
            status_at = datetime.fromtimestamp(mtime, timezone.utc)
            status_stale = interval > 0 and age > 2 * interval
            if interval <= 0 or status_stale or age < -5:
                raise ValueError("status file is not current")
            connections = connections_from_status(
                content, int(_operand(merged, "status-version") or "1"), network,
            )
        except (OSError, ValueError, csv.Error):
            issues.append(Issue.STATUS_UNVERIFIED)
    log = result_paths.get("log-append") or result_paths.get("log")
    if log is not None and not log.is_file():
        issues.append(Issue.LOG_UNAVAILABLE)

    clients = None
    server = None
    if role is Role.SERVER:
        try:
            server = _server_settings(merged, cwd, roots, network)
        except (OSError, RuntimeError, ValueError):
            # Leave read-only diagnostics available when issuance capabilities are unknown.
            pass
        server_serial = None
        server_common_name = None
        if (server_cert := result_paths.get("cert")) is not None:
            try:
                certificate = _public_certificate(server_cert)
                server_serial = certificate.serial_number
                if ca is not None:
                    certificate.verify_directly_issued_by(_public_certificate(ca))
                    names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                    if (len(names) == 1 and not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                            and list(certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
                            == [ExtendedKeyUsageOID.SERVER_AUTH]):
                        server_common_name = str(names[0].value)
            except (OSError, ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
                pass
        clients = client_overview(
            records, profiles, connections, server_serial=server_serial,
            server_common_name=server_common_name,
            links_by_cn="username-as-common-name" not in merged and merged.get("x509-username-field", ("CN",)) == ("CN",),
        )
    return Instance(
        unit=unit, running=running, role=role, config=config, working_directory=cwd,
        topology=topology, ccd_directory=ccd_directory, ca_index=ca_index,
        status_file=status_file, log_file=log, ccd=ccd, certificates=certificates,
        sessions=len(connections) if connections is not None else None,
        issues=tuple(dict.fromkeys(issues)), clients=clients, ca_certificate=ca, server=server, pid=pid,
        status_at=status_at, status_stale=status_stale,
    )


def _layout_files(directories: tuple[Path, ...], roots: Roots, suffix: str) -> tuple[Path, ...]:
    files: set[Path] = set()
    for directory in directories:
        try:
            for item in islice(directory.glob(f"*{suffix}"), _MAX_ENTRIES):
                try:
                    path = _under_roots(directory, item.name, (roots.config,))
                except (OSError, RuntimeError, ValueError):
                    continue
                if path.is_file():
                    files.add(path)
        except OSError:
            continue
    return tuple(sorted(files))


def _unit_status(name: str) -> c_service_status | None:
    try:
        base, separator, identifier = name.removesuffix(".service").partition("@")
        return c_service(base, identifier if separator else None).status()
    except (OSError, ValueError):
        return None


def inspect_named_instance(name: str, roots: Roots = Roots()) -> Instance:
    """Refresh one previously selected unit through the same inventory path."""
    if not _UNIT.fullmatch(name) or name.endswith("@.service"):
        raise ValueError("not an OpenVPN instance name")
    return inspect_instance(name, _unit_status(name), roots, datetime.now(timezone.utc))


def inspect_inventory(roots: Roots = Roots(), now: datetime | None = None) -> Inventory:
    """Detect installed templates, layout, and individual loaded or enabled instances."""
    now = now or datetime.now(timezone.utc)
    available = haveSystemd()
    unit_files: set[str] = set()
    names: set[str] = set()
    if available:
        try:
            unit_files = {
                row.unit_file for row in c_service.s_units_files("openvpn*.service")
                if _UNIT.fullmatch(row.unit_file)
            }
            names = unit_files | {
                row.unit for row in c_service.s_units("openvpn*.service") if _UNIT.fullmatch(row.unit)
            }
        except OSError:
            available = False
    instances: list[Instance] = []
    for name in sorted(names):
        if name.endswith("@.service"):
            continue
        status = _unit_status(name)
        if name == "openvpn.service" and status is not None and (
            re.match(r"\{\s*path=/(?:usr/)?bin/true\s*;", status.ExecStart)
        ):
            continue
        instances.append(inspect_instance(name, status, roots, now))
    dirs = (roots.config, roots.config / "server", roots.config / "client")
    layout = StartupLayout(
        shutil.which("openvpn") is not None,
        tuple((directory, directory.is_dir()) for directory in dirs),
        roots.legacy_init.is_file(),
        tuple(sorted(unit_files)),
        _layout_files(dirs, roots, ".conf"),
        _layout_files((roots.config,), roots, ".cnf"),
        available,
    )
    return Inventory(layout, tuple(instances))
