"""Typed central storage for shared named IPv4/IPv6 CIDR lists."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from ipaddress import ip_network
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from .models import HubNetworkList, HubNetworkListsUpdate
from .schema import table_identifier
from .settings import HubSettings


_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,62}$")


class HubNetworkListsConflict(RuntimeError):
    pass


def _normalize(
    lists: Mapping[str, Sequence[str]] | Sequence[HubNetworkList],
) -> tuple[HubNetworkList, ...]:
    if isinstance(lists, Mapping):
        source = tuple(HubNetworkList(str(k), tuple(v)) for k, v in lists.items())
    else:
        source = tuple(lists)

    result: list[HubNetworkList] = []
    seen_names: set[str] = set()
    for item in source:
        if not isinstance(item, HubNetworkList):
            raise TypeError("Invalid Hub network-list item.")
        name = str(item.name or "").strip()
        if not _NAME_RE.fullmatch(name) or name in seen_names:
            raise ValueError("Invalid or duplicate network-list name.")
        seen_names.add(name)
        values: list[str] = []
        seen_values: set[str] = set()
        for raw in item.networks:
            value = str(ip_network(str(raw).strip(), strict=False))
            if value in seen_values:
                continue
            seen_values.add(value)
            values.append(value)
        if not values:
            raise ValueError(f"Network list {name} must not be empty.")
        result.append(HubNetworkList(name, tuple(values)))
    return tuple(sorted(result, key=lambda x: x.name))


def network_lists_hash(lists: Sequence[HubNetworkList]) -> str:
    normalized = _normalize(lists)
    payload = [
        {"name": item.name, "networks": sorted(item.networks)}
        for item in normalized
    ]
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_network_lists_update(
    cursor: Any,
    settings: HubSettings,
    *,
    generated_at: datetime,
) -> HubNetworkListsUpdate:
    meta = table_identifier(settings, "network_lists_meta")
    table = table_identifier(settings, "network_lists")
    cursor.execute(
        f"SELECT revision FROM {meta} WHERE id=1"
    )
    row = cursor.fetchone()
    if row is None:
        raise RuntimeError("Network-list metadata row is missing.")
    revision = int(row[0] or 0)

    cursor.execute(
        f"SELECT list_name,position,network FROM {table} "
        "ORDER BY list_name,position"
    )
    grouped: dict[str, list[str]] = {}
    for name, position, network in cursor.fetchall():
        del position
        grouped.setdefault(str(name), []).append(str(network))
    lists = _normalize(grouped)
    update = HubNetworkListsUpdate(
        revision=revision,
        generated_at=generated_at,
        policy_hash="",
        lists=lists,
    )
    return replace(update, policy_hash=network_lists_hash(update.lists))


def replace_network_lists(
    cursor: Any,
    settings: HubSettings,
    *,
    expected_revision: int,
    lists: Mapping[str, Sequence[str]] | Sequence[HubNetworkList],
    updated_by: str,
    now: datetime,
) -> HubNetworkListsUpdate:
    if isinstance(expected_revision, bool) or int(expected_revision) < 0:
        raise ValueError("Invalid expected network-list revision.")
    actor = str(updated_by or "").strip()
    if not actor or len(actor) > 128:
        raise ValueError("Invalid network-list writer identity.")

    normalized = _normalize(lists)
    meta = table_identifier(settings, "network_lists_meta")
    table = table_identifier(settings, "network_lists")
    cursor.execute(
        f"SELECT revision FROM {meta} WHERE id=1 FOR UPDATE"
    )
    row = cursor.fetchone()
    if row is None:
        raise RuntimeError("Network-list metadata row is missing.")
    current = int(row[0] or 0)
    if current != int(expected_revision):
        raise HubNetworkListsConflict(
            f"Network-list revision conflict: expected {expected_revision}, current {current}."
        )

    next_revision = current + 1
    cursor.execute(f"DELETE FROM {table}")
    rows = [
        (item.name, position, network, now)
        for item in normalized
        for position, network in enumerate(item.networks)
    ]
    if rows:
        cursor.executemany(
            f"INSERT INTO {table} "
            "(list_name,position,network,updated_at) VALUES (%s,%s,%s,%s)",
            rows,
        )
    cursor.execute(
        f"UPDATE {meta} SET revision=%s,updated_at=%s,updated_by=%s WHERE id=1",
        (next_revision, now, actor),
    )
    update = HubNetworkListsUpdate(
        revision=next_revision,
        generated_at=(
            now.replace(tzinfo=timezone.utc)
            if now.tzinfo is None else now.astimezone(timezone.utc)
        ),
        policy_hash="",
        lists=normalized,
    )
    return replace(update, policy_hash=network_lists_hash(update.lists))
