"""Publish verified PHP versions and non-secret module/package metadata."""

import re
import subprocess

from libs.app.hub.models import (
    PHP_HUB_SCHEMA_VERSION, HubContext, HubPhpInventory, HubPhpPackage, HubPhpRuntime, HubProviderSnapshot,
)
from libs.app.php_manager.apt_review import available_apt_cli_versions, read_apt_series
from libs.app.php_manager.catalog import minor_version
from libs.app.php_manager.discovery import discover_php
from libs.app.php_manager.managed_inventory import read_managed_builds


HUB_PROVIDER_KEY = "php_inventory"
MIN_SCHEMA_VERSION = PHP_HUB_SCHEMA_VERSION
_MODULE_NAME = re.compile(r"[A-Za-z0-9_ -]{1,64}")


def hub_collect(context: HubContext) -> HubProviderSnapshot:
    del context
    inventory = discover_php(pool_roots=(), systemd_roots=(), ispconfig_marker_paths=())
    runtimes: set[HubPhpRuntime] = set()
    for row in inventory["installations"]:
        if row.get("status") != "observed" or not row.get("version"):
            continue
        modules = row["modules"]
        loaded = tuple(sorted({
            name for section in ("PHP Modules", "Zend Modules")
            for name in modules.get(section, ()) if _MODULE_NAME.fullmatch(name)
        })) if row["sapi"] == "cli" else None
        runtimes.add(HubPhpRuntime(row["version"], row["sapi"], modules=loaded))
    for build in read_managed_builds():
        runtimes.update(HubPhpRuntime(build.version, sapi, managed=True) for sapi in ("cli", "fpm"))
    series = sorted({value for row in runtimes if not row.managed and (value := minor_version(row.version))})
    packages: dict[str, HubPhpPackage] = {}
    try:
        packages.update((name, HubPhpPackage(name, repository_candidate=version))
                        for name, version in available_apt_cli_versions().items())
        for version in series:
            snapshot = read_apt_series(version)
            for name in sorted(snapshot.installed.keys() | snapshot.repositories):
                packages[name] = HubPhpPackage(
                    name, snapshot.installed.get(name, ""),
                    snapshot.candidates[name] if name in snapshot.repositories else "",
                )
    except (OSError, ValueError, subprocess.SubprocessError):
        package_items = None
    else:
        package_items = tuple(packages[name] for name in sorted(packages))
    observed = tuple(sorted(runtimes, key=lambda row: (row.version, row.sapi, row.managed, row.modules or ())))
    return HubProviderSnapshot(
        HUB_PROVIDER_KEY, HUB_PROVIDER_KEY, (HubPhpInventory(observed, package_items),),
        min_schema_version=MIN_SCHEMA_VERSION,
    )
