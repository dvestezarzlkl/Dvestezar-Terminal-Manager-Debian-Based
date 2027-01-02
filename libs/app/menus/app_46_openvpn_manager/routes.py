"""Named, per-server CCD routes. Saving a catalogue never changes live client files."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from ipaddress import IPv4Network
import json
from itertools import islice
from pathlib import Path
import re
from typing import TYPE_CHECKING

from libs.JBLibs.managed_fs import ManagedPathSnapshot, ensure_managed_file, restore_managed_path

from .inventory import _config_options, _read_text
from .issuance_files import issuance_lock, load_pending, snapshot_output
from .webmin_ca import read_ca_file

if TYPE_CHECKING:
    from .client_provision import Target


class RouteError(ValueError):
    """The route catalogue or the reviewed client routes are unsafe or changed."""


class RouteKind(Enum):
    PUSH = "push"
    BEHIND_CLIENT = "iroute"


@dataclass(frozen=True)
class CCDRoute:
    """PUSH is sent to this client; IROUTE declares a LAN behind this client."""

    name: str
    network: IPv4Network
    kind: RouteKind = RouteKind.PUSH

    def line(self) -> str:
        value = f"route {self.network.network_address} {self.network.netmask}"
        return f'push "{value}"' if self.kind is RouteKind.PUSH else "i" + value


@dataclass(frozen=True)
class RouteCatalogue:
    before: ManagedPathSnapshot
    entries: tuple[CCDRoute, ...]


_BEGIN = "# BEGIN SysApps CCD routes"
_END = "# END SysApps CCD routes"
_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")


def _validate(entries: tuple[CCDRoute, ...]) -> None:
    if not isinstance(entries, tuple) or len(entries) > 256:
        raise RouteError("invalid route catalogue")
    names: set[str] = set()
    networks: set[tuple[RouteKind, IPv4Network]] = set()
    for row in entries:
        if (not isinstance(row, CCDRoute) or not _NAME.fullmatch(row.name)
                or not isinstance(row.network, IPv4Network) or row.network.prefixlen == 0
                or row.network.is_multicast or row.network.is_loopback or row.network.is_link_local
                or row.network.network_address.is_unspecified or not isinstance(row.kind, RouteKind)
                or row.name.casefold() in names or (row.kind, row.network) in networks):
            raise RouteError("duplicate or invalid route name, IPv4 network or mode")
        names.add(row.name.casefold())
        networks.add((row.kind, row.network))


def load_catalogue(target: Target) -> RouteCatalogue:
    path = target.ccd.parent / ".sysapps-ccd-routes.json"
    state = snapshot_output(path)
    if state.kind == "missing":
        return RouteCatalogue(state, ())
    data = json.loads(read_ca_file(path, 64 * 1024).data)
    try:
        if set(data) != {"version", "routes"} or data["version"] != 1 or not isinstance(data["routes"], list):
            raise ValueError("unsupported catalogue")
        entries = []
        for row in data["routes"]:
            if set(row) != {"name", "network", "kind"}:
                raise ValueError("unsupported route fields")
            entries.append(CCDRoute(row["name"], IPv4Network(row["network"]), RouteKind(row["kind"])))
        result = tuple(entries)
        _validate(result)
        return RouteCatalogue(state, result)
    except (ValueError, KeyError, TypeError) as error:
        raise RouteError("unverified route catalogue") from error


def _ccd_files(target: Target) -> tuple[Path, ...]:
    """Read current on-disk owners under the caller's lock, not the earlier menu snapshot."""
    entries = tuple(islice(target.ccd.iterdir(), 2049))
    if len(entries) > 2048:
        raise RouteError("too many CCD entries")
    return tuple(path for path in entries if not path.name.startswith(".") and not path.is_dir())


def save_catalogue(target: Target, reviewed: RouteCatalogue, entries: tuple[CCDRoute, ...]) -> None:
    _validate(entries)
    if any(row.network.overlaps(target.network) for row in entries):
        raise RouteError("a client route overlaps the VPN network")
    with issuance_lock(target.ca):
        if load_pending(target.ca) or load_catalogue(target) != reviewed:
            raise RouteError("CA busy or route catalogue changed after preview")
        altered = [row for row in reviewed.entries if row not in entries]
        for path in _ccd_files(target) if altered else ():
            text = read_ca_file(path).data.decode("utf-8")
            if any("# SysApps route: " + row.name + "\n" in text for row in altered):
                raise RouteError("remove this route from assigned clients before changing its definition")
        data = {"version": 1, "routes": [{"name": row.name, "network": str(row.network), "kind": row.kind.value}
                                         for row in entries]}
        content = (json.dumps(data, indent=2) + "\n").encode("ascii")
        try:
            ensure_managed_file(reviewed.before.path, content, mode=0o600)
            if load_catalogue(target).entries != entries:
                raise RouteError("route catalogue did not verify")
        except Exception:
            if snapshot_output(reviewed.before.path).data == content:
                restore_managed_path(reviewed.before)
            raise


def validate_routes(target: Target, entries: tuple[CCDRoute, ...], *, common_name: str = "") -> None:
    """Check selection against fresh definitions and all existing LAN owners."""
    _validate(entries)
    catalogue = load_catalogue(target)
    if any(row not in catalogue.entries for row in entries):
        raise RouteError("selected route changed or is no longer in the catalogue")
    if any(row.network.overlaps(target.network) for row in entries):
        raise RouteError("client route overlaps the VPN subnet")
    behind = [row for row in entries if row.kind is RouteKind.BEHIND_CLIENT]
    for index, row in enumerate(behind):
        if any(row.network.overlaps(other.network) for other in behind[index + 1:]):
            raise RouteError("selected client LAN routes overlap")
    if not behind:
        return
    assert target.instance.config is not None
    options = _config_options(_read_text(target.instance.config)[0])
    server_routes = {IPv4Network(f"{args[0]}/{args[1]}") for key, args in options if key == "route" and len(args) >= 2}
    if any(row.network not in server_routes for row in behind):
        raise RouteError("iroute requires the matching route already configured on the server")
    for path in _ccd_files(target):
        if path.name == common_name:
            continue
        for name, args in _config_options(read_ca_file(path).data.decode("utf-8")):
            if name == "iroute":
                if len(args) != 2:
                    raise RouteError("another client LAN route is unverified")
                existing = IPv4Network(f"{args[0]}/{args[1]}")
                if any(row.network.overlaps(existing) for row in behind):
                    raise RouteError("the LAN is already assigned to another client")


def render_ccd_routes(entries: tuple[CCDRoute, ...]) -> str:
    _validate(entries)
    if not entries:
        return ""
    rows = [_BEGIN]
    for row in entries:
        rows.extend(("# SysApps route: " + row.name, row.line()))
    return "\n".join((*rows, _END)) + "\n"


def replace_ccd_routes(previous: str, entries: tuple[CCDRoute, ...]) -> str:
    """Replace only our complete block; keep IP, manual routes, comments and other CCD options."""
    if previous.count(_BEGIN) != previous.count(_END) or previous.count(_BEGIN) > 1:
        raise RouteError("malformed managed CCD route block")
    if _BEGIN in previous:
        start, end = previous.index(_BEGIN), previous.index(_END)
        if end < start or (start > 0 and previous[start - 1] != "\n"):
            raise RouteError("malformed managed CCD route block")
        previous = previous[:start] + previous[end + len(_END):].lstrip("\r\n")
    return previous.rstrip("\r\n") + "\n" + render_ccd_routes(entries)


def selected_routes(target: Target, common_name: str) -> tuple[CCDRoute, ...]:
    if _NAME.fullmatch(common_name) is None:
        raise RouteError("invalid client CN")
    text = read_ca_file(target.ccd / common_name).data.decode("utf-8")
    names = re.findall(r"(?m)^# SysApps route: ([a-zA-Z0-9_.-]+)$", text)
    return tuple(row for row in load_catalogue(target).entries if row.name in names)


def apply_ccd_routes(target: Target, common_name: str, entries: tuple[CCDRoute, ...]) -> None:
    """Explicit, single-file Apply under CA lock. A new client connection reads the CCD."""
    if _NAME.fullmatch(common_name) is None:
        raise RouteError("invalid client CN")
    with issuance_lock(target.ca):
        if load_pending(target.ca):
            raise RouteError("CA has an operation awaiting recovery")
        validate_routes(target, entries, common_name=common_name)
        before = read_ca_file(target.ccd / common_name)
        content = replace_ccd_routes(before.data.decode("utf-8"), entries).encode("utf-8")
        try:
            ensure_managed_file(before.path, content, mode=before.mode, uid=before.uid, gid=before.gid)
            if read_ca_file(before.path).data != content:
                raise RouteError("CCD routes did not verify")
        except Exception:
            if snapshot_output(before.path).data == content:
                restore_managed_path(before)
            raise
