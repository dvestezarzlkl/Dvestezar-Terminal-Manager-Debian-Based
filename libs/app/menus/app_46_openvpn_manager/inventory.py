"""Read the locally configured OpenVPN instances through JBLibs systemd discovery."""

from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv4Network
from itertools import islice
import os
from pathlib import Path
import re
import shlex
import shutil
import stat

from libs.JBLibs.helper import haveSystemd
from libs.JBLibs.systemdService import c_service, c_service_status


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
    "cd", "config", "client", "mode", "server", "server-bridge", "topology",
    "client-config-dir", "ccd-exclusive", "ca", "status", "status-version", "log", "log-append",
    "ifconfig-push", "iroute", "push",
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


def _utc_asn1(value: str) -> datetime:
    if re.fullmatch(r"\d{12}Z", value):
        year = int(value[:2])
        value = f"{(1900 if year >= 50 else 2000) + year:04d}{value[2:]}"
    if not re.fullmatch(r"\d{14}Z", value):
        raise ValueError("unrecognized CA expiry")
    return datetime.strptime(value, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)


def _ca_counts(text: str, now: datetime) -> CertificateCounts:
    counts: Counter[str] = Counter()
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 6 or fields[0] not in {"V", "E", "R"}:
            raise ValueError("invalid OpenSSL CA index")
        expiry = _utc_asn1(fields[1])
        state = "R" if fields[0] == "R" else ("E" if fields[0] == "E" or expiry <= now else "V")
        counts[state] += 1
    return CertificateCounts(counts["V"], counts["E"], counts["R"])


def _ccd_counts(directory: Path, network: IPv4Network | None, topology: str | None) -> CCDCounts:
    files = list(islice(directory.iterdir(), _MAX_ENTRIES + 1))
    if len(files) > _MAX_ENTRIES:
        raise ValueError("CCD listing exceeds the inventory limit")
    addresses: Counter[IPv4Address] = Counter()
    profiles = routes = pushes = 0
    for file in files:
        if file.name == "DEFAULT" or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]*", file.name):
            continue
        safe = _under_roots(directory, file.name, (directory,))
        if safe.suffix.lower() in {".key", ".pem", ".p12", ".ovpn", ".crt"}:
            raise ValueError("unexpected file in CCD")
        text, _ = _read_text(safe, limit=32 * 1024)
        profiles += 1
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
        if static_ip:
            addresses[static_ip] += 1
    return CCDCounts(profiles, sum(addresses.values()), routes, pushes, sum(n > 1 for n in addresses.values()))


def _session_count(text: str, version: int) -> int:
    lines = text.splitlines()
    if not lines or lines[-1].strip() != "END":
        raise ValueError("incomplete OpenVPN status")
    if version == 1:
        header = next((i for i, line in enumerate(lines) if line.startswith("Common Name,Real Address,")), -1)
        if lines[0] != "OpenVPN CLIENT LIST" or header < 0:
            raise ValueError("unexpected OpenVPN status v1")
        end = lines.index("ROUTING TABLE", header + 1)
        rows = list(csv.reader(lines[header + 1:end], strict=True))
        if any(len(row) < 5 or not row[0] for row in rows):
            raise ValueError("malformed OpenVPN status v1")
        return len(rows)
    if version not in {2, 3}:
        raise ValueError("unsupported OpenVPN status version")
    rows = list(csv.reader(lines, delimiter="," if version == 2 else "\t", strict=True))
    header = next((row[2:] for row in rows if row[:2] == ["HEADER", "CLIENT_LIST"]), None)
    if header is None or "Common Name" not in header:
        raise ValueError("missing OpenVPN status client header")
    col = 1 + header.index("Common Name")
    clients = [row for row in rows if row and row[0] == "CLIENT_LIST"]
    if any(len(row) != 1 + len(header) or not row[col] for row in clients):
        raise ValueError("malformed OpenVPN client status")
    return len(clients)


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
        return _inspect_paths(unit, running, config, cwd, merged, roots, now, status.ActiveState == "failed")
    except (OSError, RuntimeError, ValueError):
        return Instance(unit, running, config=config, working_directory=cwd, issues=(Issue.CONFIG_UNSUPPORTED,))


def _inspect_paths(
    unit: str, running: bool, config: Path, cwd: Path,
    merged: dict[str, tuple[str, ...]], roots: Roots, now: datetime, failed: bool,
) -> Instance:
    issues: list[Issue] = [Issue.UNIT_FAILED] if failed else []
    server = "server" in merged or "server-bridge" in merged or merged.get("mode") == ("server",)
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
    for directive in ("client-config-dir", "ca", "status", "log", "log-append"):
        try:
            if (argument := _operand(merged, directive)) is not None and argument != "[inline]":
                result_paths[directive] = _under_roots(cwd, argument, roots.allowed)
        except (OSError, RuntimeError, ValueError):
            issues.append(Issue.UNSAFE_PATH)
    ccd_directory = result_paths.get("client-config-dir")
    ccd = None
    if ccd_directory is not None:
        try:
            ccd = _ccd_counts(ccd_directory, network, topology)
            if ccd.duplicate_ips:
                issues.append(Issue.CCD_CONFLICT)
        except (OSError, ValueError, RuntimeError):
            issues.append(Issue.CCD_UNVERIFIED)
    elif "ccd-exclusive" in merged:
        issues.append(Issue.CCD_UNVERIFIED)

    ca_index = None
    certificates = None
    if role is Role.SERVER:
        try:
            ca = result_paths.get("ca")
            if ca is None or not ca.is_file():
                raise ValueError("no locally verified CA file")
            ca_index = _under_roots(ca.parent, "index.txt", (roots.config,))
            certificates = _ca_counts(_read_text(ca_index)[0], now)
        except (OSError, ValueError, RuntimeError):
            issues.append(Issue.CA_UNVERIFIED)

    status_file = result_paths.get("status")
    sessions = None
    if role is Role.SERVER and running:
        try:
            if status_file is None:
                raise ValueError("status file not configured")
            interval = int(merged["status"][1]) if len(merged.get("status", ())) > 1 else 60
            content, mtime = _read_text(status_file)
            age = now.timestamp() - mtime
            if interval <= 0 or age > 2 * interval or age < -5:
                raise ValueError("status file is not current")
            sessions = _session_count(content, int(_operand(merged, "status-version") or "1"))
        except (OSError, ValueError, csv.Error):
            issues.append(Issue.STATUS_UNVERIFIED)
    log = result_paths.get("log-append") or result_paths.get("log")
    if log is not None and not log.is_file():
        issues.append(Issue.LOG_UNAVAILABLE)

    return Instance(
        unit, running, role, config, cwd, topology, ccd_directory, ca_index,
        status_file, log, ccd, certificates, sessions, tuple(dict.fromkeys(issues)),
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
        try:
            base, separator, identifier = name.removesuffix(".service").partition("@")
            status = c_service(base, identifier if separator else None).status()
        except (OSError, ValueError):
            status = None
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