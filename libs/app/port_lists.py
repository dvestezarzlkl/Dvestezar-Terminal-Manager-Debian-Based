"""Local named TCP/UDP port groups used by host-owned security policies.

The catalog is deliberately separate from ``firewall.json``.  A firewall rule
stores stable references and the effective firewall projection resolves them
to the concrete comma/range expression consumed by the compiler.  Built-in
groups are immutable; the JSON file contains only user-owned groups.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import tempfile

from libs.app.network_lists import NetworkListError, normalize_name


DEFAULT_PATH = Path("/etc/jb_sys_apps/port_lists.json")
SSH_CONFIGURED_NAME = "ssh_cfg"
_PORT_RE = re.compile(
    r"^[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*$"
)
_MAX_LISTS = 256
_MAX_TERMS = 256


class PortListError(ValueError):
    pass


def normalize_port_spec(value: object, label: str = "ports") -> str:
    """Return a canonical comma/range port expression."""
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        raise PortListError(f"{label} must be a string.")
    text = value.strip()
    if len(text) > 1024 or not _PORT_RE.fullmatch(text):
        raise PortListError(f"Invalid {label}: expected 80,443,3000-3010.")
    ranges: list[tuple[int, int]] = []
    for token in text.split(","):
        lo, sep, hi = token.partition("-")
        first, last = int(lo), int(hi) if sep else int(lo)
        if not 1 <= first <= last <= 65535:
            raise PortListError(f"Invalid {label} range (1..65535).")
        ranges.append((first, last))
    ranges.sort()
    if any(first <= previous_last for (_, previous_last), (first, _) in zip(
        ranges, ranges[1:]
    )):
        raise PortListError(f"Overlapping or duplicate {label} ranges.")
    return ",".join(
        str(first) if first == last else f"{first}-{last}"
        for first, last in ranges
    )


def _terms(raw_values: object, label: str) -> tuple[str, ...]:
    if not isinstance(raw_values, (list, tuple)) or not raw_values:
        raise PortListError(f"Port list {label} must not be empty.")
    if len(raw_values) > _MAX_TERMS:
        raise PortListError(f"Port list {label} has too many entries.")
    joined: list[str] = []
    for raw_value in raw_values:
        if not isinstance(raw_value, str):
            raise PortListError(f"Port list {label} contains a non-string value.")
        spec = normalize_port_spec(raw_value, f"port list {label}")
        if spec:
            joined.extend(spec.split(","))
    if not joined:
        raise PortListError(f"Port list {label} must not be empty.")
    try:
        normalized = normalize_port_spec(",".join(joined), f"port list {label}")
    except PortListError:
        raise
    return tuple(normalized.split(","))


def _validate_non_overlapping_terms(terms: list[str]) -> None:
    intervals: list[tuple[int, int]] = []
    for term in terms:
        first, separator, last = term.partition("-")
        intervals.append((int(first), int(last) if separator else int(first)))
    intervals.sort()
    if any(first <= previous_last for (_, previous_last), (first, _) in zip(
        intervals, intervals[1:]
    )):
        raise PortListError("Resolved port groups contain overlapping ranges.")


_BUILTIN_PORT_LISTS: dict[str, tuple[str, ...]] = {
    "http": ("80",),
    "https": ("443",),
    "mssql": ("1433", "1434"),
    "mysql": ("3306",),
    "smtp": ("25", "465", "587"),
    "smtps": ("465",),
    "submission": ("587",),
    "rdp": ("3389",),
    "imap": ("143",),
    "imaps": ("993",),
    "pop3": ("110",),
    "pops": ("995",),
    "pop3s": ("995",),
    "ovpn": ("1194",),
    "mqtt": ("1883",),
    "mqtts": ("8883",),
    "ssh_default": ("22",),
    "ftp": ("20", "21"),
    "ftps": ("989", "990"),
    "dns": ("53",),
    "ntp": ("123",),
    "ldap": ("389",),
    "ldaps": ("636",),
    "smb": ("139", "445"),
    "postgres": ("5432",),
    "redis": ("6379",),
    "http_alt": ("8080",),
    "wireguard": ("51820",),
}


def builtin_port_lists() -> dict[str, tuple[str, ...]]:
    """Return a copy of the immutable built-in catalog without SSH runtime state."""
    return dict(_BUILTIN_PORT_LISTS)


@dataclass(frozen=True)
class PortLists:
    """User-owned named port groups; built-ins are exposed by ``available``."""

    lists: dict[str, tuple[str, ...]]

    def available(
        self,
        *,
        ssh_ports: tuple[int, ...] | list[int] = (),
    ) -> dict[str, tuple[str, ...]]:
        result = dict(_BUILTIN_PORT_LISTS)
        result[SSH_CONFIGURED_NAME] = tuple(
            str(port) for port in ssh_ports if 1 <= int(port) <= 65535
        )
        for name, values in self.lists.items():
            if name not in result:
                result[name] = values
        return result

    def resolve(
        self,
        refs: tuple[str, ...] | list[str] = (),
        direct: tuple[str, ...] | list[str] = (),
        *,
        ssh_ports: tuple[int, ...] | list[int] = (),
    ) -> tuple[str, ...]:
        available = self.available(ssh_ports=ssh_ports)
        values: list[str] = []
        seen: set[str] = set()

        def append_spec(spec: object, label: str) -> None:
            normalized = normalize_port_spec(spec, label)
            for term in normalized.split(",") if normalized else ():
                if term not in seen:
                    seen.add(term)
                    values.append(term)

        for raw_ref in refs:
            try:
                ref = normalize_name(raw_ref)
            except NetworkListError as exc:
                raise PortListError(str(exc)) from exc
            if ref not in available:
                raise PortListError(f"Unknown port list: {ref}")
            if not available[ref]:
                raise PortListError(f"Port list {ref} could not be resolved.")
            for term in available[ref]:
                append_spec(term, f"port list {ref}")

        for raw_direct in direct:
            if raw_direct in (None, ""):
                continue
            append_spec(raw_direct, "direct ports")

        if len(values) > _MAX_TERMS:
            raise PortListError("Too many resolved port terms.")
        _validate_non_overlapping_terms(values)
        return tuple(values)

    def resolve_restricted(
        self,
        refs: tuple[str, ...] | list[str] = (),
        direct: tuple[str, ...] | list[str] = (),
        *,
        ssh_ports: tuple[int, ...] | list[int] = (),
    ) -> tuple[str, ...]:
        values = self.resolve(refs=refs, direct=direct, ssh_ports=ssh_ports)
        if not values:
            raise PortListError("Restricted port policy must not be empty.")
        return values


def from_dict(raw: object) -> PortLists:
    if raw is None:
        return PortLists({})
    if not isinstance(raw, dict) or raw.get("version") != 1:
        raise PortListError("Unsupported port-list configuration.")
    lists_raw = raw.get("lists", {})
    if not isinstance(lists_raw, dict) or len(lists_raw) > _MAX_LISTS:
        raise PortListError("Port lists must be an object with at most 256 lists.")
    result: dict[str, tuple[str, ...]] = {}
    for raw_name, raw_values in lists_raw.items():
        try:
            name = normalize_name(raw_name)
        except NetworkListError as exc:
            raise PortListError(str(exc)) from exc
        if name in _BUILTIN_PORT_LISTS or name == SSH_CONFIGURED_NAME:
            raise PortListError(f"Port list name is reserved: {name}")
        result[name] = _terms(raw_values, name)
    return PortLists(result)


def load(path: Path = DEFAULT_PATH) -> PortLists:
    if not path.exists():
        return PortLists({})
    if path.is_symlink() or not path.is_file():
        raise PortListError(f"Unsafe port-list path: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PortListError("Cannot read port-list configuration.") from exc
    return from_dict(raw)


def save(config: PortLists, path: Path = DEFAULT_PATH) -> None:
    normalized = from_dict({
        "version": 1,
        "lists": {name: list(values) for name, values in config.lists.items()},
    })
    path.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise PortListError(f"Unsafe port-list directory: {path.parent}")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise PortListError(f"Unsafe port-list path: {path}")
    payload = json.dumps({
        "version": 1,
        "lists": {
            name: list(values) for name, values in normalized.lists.items()
        },
    }, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    tmp = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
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
