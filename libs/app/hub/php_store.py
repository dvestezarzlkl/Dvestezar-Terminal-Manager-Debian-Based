"""Canonical wire data for PHP inventory and shared Hub templates."""

from dataclasses import asdict
import json
import re
from typing import Any

from libs.app.php_manager.extension_templates import ExtensionCatalog, decode_catalog

from .models import HubPhpInventory, HubPhpPackage, HubPhpRuntime
from .schema import table_identifier
from .settings import HubSettings


_PHP_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9._+-]{0,40})")
_PACKAGE = re.compile(r"php[0-9]+\.[0-9]+(?:-[a-z0-9][a-z0-9+.-]{0,63})?")
_PACKAGE_VERSION = re.compile(r"[A-Za-z0-9.+:~_-]{0,128}")
_MODULE_NAME = re.compile(r"[A-Za-z0-9_ -]{1,64}")


def php_inventory_json(inventory: HubPhpInventory) -> str:
    packages = inventory.packages or ()
    if len(inventory.runtimes) > 256 or len(packages) > 2048:
        raise ValueError("PHP inventory exceeds the snapshot limits.")
    for row in inventory.runtimes:
        if (not _PHP_VERSION.fullmatch(row.version) or row.sapi not in {"cli", "cgi", "fpm"}
                or type(row.managed) is not bool):
            raise ValueError("Invalid PHP runtime inventory.")
        if row.modules is not None and (row.sapi != "cli" or len(row.modules) > 256
                                        or any(not _MODULE_NAME.fullmatch(value) for value in row.modules)):
            raise ValueError("Invalid PHP module inventory.")
    if len({row.name for row in packages}) != len(packages):
        raise ValueError("Duplicate PHP package inventory.")
    for row in packages:
        if (not _PACKAGE.fullmatch(row.name) or not (row.installed or row.repository_candidate)
                or not _PACKAGE_VERSION.fullmatch(row.installed)
                or not _PACKAGE_VERSION.fullmatch(row.repository_candidate)):
            raise ValueError("Invalid PHP package inventory.")
    return json.dumps(asdict(inventory), separators=(",", ":"), ensure_ascii=True)


def parse_php_inventory(raw: str) -> HubPhpInventory:
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {"runtimes", "packages"}:
        raise ValueError("Invalid Hub PHP inventory document.")
    inventory = HubPhpInventory(
        tuple(HubPhpRuntime(
            row["version"], row["sapi"], row["managed"],
            tuple(row["modules"]) if row["modules"] is not None else None,
        ) for row in data["runtimes"]),
        None if data["packages"] is None else tuple(HubPhpPackage(**row) for row in data["packages"]),
    )
    php_inventory_json(inventory)
    return inventory


def load_php_catalog(cursor: Any, settings: HubSettings, *, for_update: bool = False) -> ExtensionCatalog:
    table = table_identifier(settings, "php_extension_catalog")
    suffix = " FOR UPDATE" if for_update else ""
    cursor.execute(f"SELECT revision,catalog FROM {table} WHERE id=1{suffix}")
    row = cursor.fetchone()
    if row is None:
        raise RuntimeError("PHP extension catalog metadata is missing.")
    catalog = decode_catalog(row[1])
    if catalog.revision != row[0]:
        raise ValueError("PHP extension catalog revision mismatch.")
    return catalog
