"""Shared named IPv4/IPv6 CIDR lists for SysApps security policies."""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_network
import json
import os
from pathlib import Path
import re
import tempfile


DEFAULT_PATH = Path("/etc/jb_sys_apps/network_lists.json")
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,62}$")


class NetworkListError(ValueError):
    pass


def normalize_network(value: str) -> str:
    text = str(value).strip()
    if not text:
        raise NetworkListError("Empty IP/CIDR value.")
    try:
        return str(ip_network(text, strict=False))
    except ValueError as exc:
        raise NetworkListError(f"Invalid IP/CIDR: {text}") from exc


def normalize_name(value: str) -> str:
    name = str(value).strip()
    if not _NAME_RE.fullmatch(name):
        raise NetworkListError("List id must be an ASCII identifier.")
    return name


@dataclass(frozen=True)
class NetworkLists:
    lists: dict[str, tuple[str, ...]]

    def resolve(
        self,
        refs: tuple[str, ...] | list[str] = (),
        direct: tuple[str, ...] | list[str] = (),
    ) -> tuple[str, ...]:
        values: list[str] = []
        seen: set[str] = set()
        for raw_ref in refs:
            ref = normalize_name(raw_ref)
            if ref not in self.lists:
                raise NetworkListError(f"Unknown network list: {ref}")
            if not self.lists[ref]:
                raise NetworkListError(f"Network list {ref} must not be empty.")
            for raw_network in self.lists[ref]:
                network = normalize_network(raw_network)
                if network not in seen:
                    seen.add(network)
                    values.append(network)
        for raw in direct:
            network = normalize_network(raw)
            if network not in seen:
                seen.add(network)
                values.append(network)
        return tuple(values)

    def resolve_restricted(
        self,
        refs: tuple[str, ...] | list[str] = (),
        direct: tuple[str, ...] | list[str] = (),
        *,
        max_networks: int = 256,
    ) -> tuple[str, ...]:
        """Resolve a bounded, explicitly restricted source policy."""
        values = self.resolve(refs=refs, direct=direct)
        if not values:
            raise NetworkListError("Restricted source policy must not be empty.")
        if any(ip_network(value).prefixlen == 0 for value in values):
            raise NetworkListError("Restricted source policy must not contain /0.")
        if len(values) > max_networks:
            raise NetworkListError("Too many resolved source networks.")
        return values


def from_dict(raw: object) -> NetworkLists:
    if raw is None:
        return NetworkLists({})
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise NetworkListError("Unsupported network-list configuration.")
    lists_raw = raw.get("lists", {})
    if not isinstance(lists_raw, dict):
        raise NetworkListError("Network lists must be an object.")
    result: dict[str, tuple[str, ...]] = {}
    for raw_name, raw_values in lists_raw.items():
        name = normalize_name(raw_name)
        if not isinstance(raw_values, list) or not raw_values:
            raise NetworkListError(f"Network list {name} must not be empty.")
        normalized: list[str] = []
        seen: set[str] = set()
        for raw_value in raw_values:
            network = normalize_network(raw_value)
            if network in seen:
                continue
            seen.add(network)
            normalized.append(network)
        result[name] = tuple(normalized)
    return NetworkLists(result)


def load(path: Path = DEFAULT_PATH) -> NetworkLists:
    if not path.exists():
        return NetworkLists({})
    if path.is_symlink() or not path.is_file():
        raise NetworkListError(f"Unsafe network-list path: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise NetworkListError("Cannot read network-list configuration.") from exc
    return from_dict(raw)


def save(config: NetworkLists, path: Path = DEFAULT_PATH) -> None:
    normalized = from_dict({
        "version": 1,
        "lists": {name: list(values) for name, values in config.lists.items()},
    })
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise NetworkListError(f"Unsafe network-list directory: {path.parent}")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise NetworkListError(f"Unsafe network-list path: {path}")
    payload = json.dumps({
        "version": 1,
        "lists": {name: list(values) for name, values in normalized.lists.items()},
    }, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    finally:
        if tmp.exists():
            tmp.unlink()
