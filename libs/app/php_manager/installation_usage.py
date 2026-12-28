"""Read-only PHP installation views shared by the terminal menu and JSON."""

from collections import Counter
from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import Any

from .apache_handlers import read_apache_handlers
from .catalog import minor_version
from .discovery import observe_fpm_service
from .ispconfig_inventory import ISPConfigInventory, Website
from .ispconfig_registration import (
    SAPI_REGISTRATION_FIELDS, SAPI_WEBSITE_MODES, AssignedWebsite, Registration, RegistrationMatch,
    _normalise_field, field_values, match_registration, read_assigned_websites, read_registrations,
    sapi_registrations,
)
from .managed_inventory import ManagedPhp, read_managed_builds


@dataclass(frozen=True)
class InstallationView:
    series: str
    builds: tuple[str, ...]
    binaries: list[dict[str, Any]]
    services: list[dict[str, Any]]
    pools: list[dict[str, Any]]
    managed: bool = False

    @property
    def fields(self) -> dict[str, str]:
        return field_values(self.binaries, self.services, self.pools)

    @property
    def sockets(self) -> frozenset[str]:
        if not self.services or len(self.services) != 1 or any(pool.get("read_error") for pool in self.pools):
            return frozenset()
        found = [os.path.realpath(pool["listen"]["path"]) for pool in self.pools
                 if pool.get("listen", {}).get("kind") == "unix_socket"
                 and str(pool["listen"].get("path", "")).startswith("/")]
        return frozenset(found) if len(found) == len(set(found)) else frozenset()


@dataclass(frozen=True)
class ConfiguredSapiUsage:
    """Panel records tied to one unambiguous local SAPI endpoint."""

    registrations: tuple[Registration, ...]
    websites: tuple[Website, ...]


@dataclass(frozen=True)
class InstallationUsage:
    installation: InstallationView
    ispconfig_state: str
    registration: RegistrationMatch
    apache_vhosts: int | None
    registration_counts: dict[str, int | None] = field(default_factory=dict)
    panel_usage: dict[str, ConfiguredSapiUsage] = field(default_factory=dict)

    @property
    def ispconfig_webs(self) -> int | None:
        row = self.registration.observed
        return row.web_count if self.registration.state == "registered" and row is not None else None

    @property
    def fpm_ispconfig_webs(self) -> int | None:
        return self.configured_website_count("fpm")

    def configured_website_count(self, sapi: str) -> int | None:
        """Show explicit panel assignments across all matching registration IDs."""
        panel = self.panel_usage.get(sapi)
        if sapi in SAPI_WEBSITE_MODES and panel is not None:
            return len(panel.websites)
        return self.ispconfig_webs_for(sapi)

    def configured_websites(self, sapi: str) -> tuple[Website, ...] | tuple[AssignedWebsite, ...] | None:
        """Report panel assignments independently of the full registration-field safety check."""
        panel = self.panel_usage.get(sapi)
        if sapi in SAPI_WEBSITE_MODES and panel is not None:
            return panel.websites
        return self.assigned_websites(sapi)

    def ispconfig_webs_for(self, sapi: str) -> int | None:
        """Return confirmed website assignments by SAPI, with unknown distinct from zero."""
        if sapi not in SAPI_WEBSITE_MODES:
            return None
        match = self.registration.for_field(SAPI_REGISTRATION_FIELDS[sapi])
        if (self.ispconfig_state == "confirmed-absent" or match.state == "not_registered"
                or self.registration_counts.get(sapi) == 0):
            return 0
        if match.state != "registered" or match.observed is None:
            return None
        return match.observed.fpm_web_count if sapi == "fpm" else match.observed.cgi_web_count

    def assigned_websites(self, sapi: str) -> tuple[AssignedWebsite, ...] | None:
        if sapi not in SAPI_WEBSITE_MODES:
            return None
        match = self.registration.for_field(SAPI_REGISTRATION_FIELDS[sapi])
        if match.state == "registered" and match.observed is not None:
            return read_assigned_websites(match.observed, sapi)
        return () if self.ispconfig_webs_for(sapi) == 0 else None

    def summary(self) -> dict[str, Any]:
        row = self.registration.observed
        return {
            "series": self.installation.series,
            "versions": self.installation.builds,
            "origin": "managed" if self.installation.managed else "system",
            "ispconfig": {
                "state": self.ispconfig_state,
                "registration": self.registration.state,
                "server_id": row.server_id if row is not None else None,
                "server_php_id": row.record_id if row is not None else None,
                "active": row.active if self.registration.state == "registered" and row is not None else None,
                "web_count": self.ispconfig_webs,
            },
            "apache": {
                "basis": "enabled_vhost_configuration",
                "state": "verified" if self.apache_vhosts is not None else "unverified",
                "vhost_count": self.apache_vhosts,
            },
        }


def _under(config: dict[str, Any], directory: Path) -> bool:
    path = config.get("canonical_config") or config.get("config")
    return isinstance(path, str) and Path(os.path.realpath(path)).is_relative_to(Path(os.path.realpath(directory)))


def _managed_view(build: ManagedPhp, pools: list[dict[str, Any]]) -> InstallationView:
    unit = observe_fpm_service(build.unit) or {}
    return InstallationView(
        build.series, (build.version,),
        [{"sapi": sapi, "binary": str(build.prefix / binary), "version": build.version,
          "status": "observed", "provenance": "managed-verified",
          "ini": {"Loaded Configuration File": str(build.prefix / "etc/php.ini")}}
         for sapi, binary in (("cli", "bin/php"), ("fpm", "sbin/php-fpm"))],
        [{"unit": build.unit, "php_version": build.series,
          "state": unit.get("active_state", "unknown"), "managed": True,
          "path": f"/etc/systemd/system/{build.unit}", "systemd_observation": unit,
          "state_source": "systemd_show" if unit else "systemd_probe_unavailable"}],
        [{**pool, "php_version": build.series} for pool in pools if _under(pool, build.prefix / "etc/php-fpm.d")],
        managed=True,
    )


def read_installation_usage(
    inventory: dict[str, Any], panel: ISPConfigInventory | None = None,
) -> tuple[InstallationUsage, ...]:
    """Associate distinct installations with independent configured usage counts."""
    initial = inventory.get("installations", [])
    services = inventory.get("services", [])
    pools = inventory.get("pools", [])
    system_pools = [pool for pool in pools if _under(pool, Path("/etc/php"))]
    series = {version for rows, key in ((initial, "version"), (services, "php_version"), (system_pools, "php_version"))
              for row in rows if (version := minor_version(row.get(key))) is not None}
    views = []
    for version in sorted(series, key=lambda value: tuple(map(int, value.split(".")))):
        binaries = [row for row in initial if minor_version(row.get("version")) == version]
        views.append(InstallationView(
            version, tuple(sorted({row["version"] for row in binaries})), binaries,
            [row for row in services if minor_version(row.get("php_version")) == version],
            [pool for pool in system_pools if _under(pool, Path("/etc/php") / version / "fpm")],
        ))
    views.extend(_managed_view(build, pools) for build in read_managed_builds())
    state = inventory.get("ispconfig", {}).get("state", "unknown")
    if state != "confirmed-present":
        panel = None
    records = panel.registrations if panel is not None else (
        read_registrations() if views and state == "confirmed-present" else None
    )
    apache = read_apache_handlers() if views else None
    observed_fields = tuple(view.fields for view in views)
    observed_sapis = Counter(
        (key, _normalise_field(key, fields[key]))
        for fields in observed_fields for key in SAPI_REGISTRATION_FIELDS.values() if key in fields
    )
    matches = tuple(match_registration(fields, records) for fields in observed_fields)
    identities = Counter(match.observed.record_id for match in matches
                         if match.state == "registered" and match.observed is not None)
    all_sockets = tuple(view.sockets for view in views)
    endpoints = Counter(sock for sockets in all_sockets for sock in sockets)
    result = []
    for view, fields, match, sockets in zip(views, observed_fields, matches, all_sockets):
        if match.observed is not None and identities[match.observed.record_id] > 1:
            match = RegistrationMatch("unverified", match.observed, "Multiple PHP installations match the registration")
        count = (apache.count(sockets) if apache is not None and all(endpoints[s] == 1 for s in sockets)
                 else None)
        registrations: dict[str, int | None] = {}
        panel_usage: dict[str, ConfiguredSapiUsage] = {}
        for sapi, key in SAPI_REGISTRATION_FIELDS.items():
            observed = any(row.get("sapi") == sapi for row in view.binaries)
            if sapi == "fpm":
                observed = observed or bool(view.services or view.pools)
            if state == "confirmed-absent":
                registrations[sapi] = 0
            elif records is not None and key in fields:
                linked = sapi_registrations(records, key, fields[key])
                ids = {registration.record_id for registration in linked}
                registrations[sapi] = len(ids)
                if panel is not None and observed_sapis[(key, _normalise_field(key, fields[key]))] == 1:
                    mode = SAPI_WEBSITE_MODES.get(sapi)
                    websites = tuple(site for site in panel.websites if site.registration_id in ids and site.php == mode)
                    panel_usage[sapi] = ConfiguredSapiUsage(linked, websites)
            else:
                registrations[sapi] = 0 if records is not None and not observed else None
        result.append(InstallationUsage(view, state, match, count, registrations, panel_usage))
    return tuple(result)


def usage_inventory(
    inventory: dict[str, Any], usage: tuple[InstallationUsage, ...],
) -> dict[str, Any]:
    """Add verified-or-unknown configured usage beside existing inventory fields."""
    policy = {
        **inventory.get("configuration_policy", {}),
        "ispconfig_usage_access": "local_socket_read_only_when_ispconfig_confirmed",
        "apache_usage_access": "read_only_enabled_vhost_configuration",
    }
    return {**inventory, "configuration_policy": policy,
            "installation_usage": [item.summary() for item in usage]}
