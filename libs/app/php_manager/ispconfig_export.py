"""Read-only export of observed PHP-FPM data for ISPConfig review.

The export is intentionally not an ISPConfig import payload.  It contains
only paths, allow-listed service state, the selected CLI ini locations and
sanitized FPM pool sockets.  It never opens ``dbispconfig`` and never writes a
pool, service or website record.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import PurePath
from typing import Any, Mapping, Optional

from .catalog import minor_version
from .installation_usage import InstallationUsage, read_installation_usage
from .ispconfig_form import RegistrationForm, registration_form


EXPORT_SCHEMA = "phpsys-ispconfig-export/v1"
_FORBIDDEN_KEYS = frozenset(
    {"apt", "apt_get", "command", "commands", "exec", "shell", "sql", "password", "secret"}
)


class ISPConfigExportBlocked(ValueError):
    """The available evidence is insufficient for a safe export."""


def _absolute_path(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 1024:
        raise ISPConfigExportBlocked(f"{field}_path_invalid")
    return value


def _safe_observation(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    allowed = {
        "load_state": "load_state",
        "active_state": "active_state",
        "sub_state": "sub_state",
        "unit_file_state": "unit_file_state",
        "fragment_path": "fragment_path",
    }
    result: dict[str, str] = {}
    for source, target in allowed.items():
        item = value.get(source)
        if isinstance(item, str) and item and len(item) <= 512:
            result[target] = item
    return result


def _safe_ini(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    result: dict[str, str] = {}
    for key in ("Loaded Configuration File", "Scan for additional .ini files in"):
        item = value.get(key)
        if isinstance(item, str) and len(item) <= 512:
            if item == "(none)" or item.startswith("/"):
                result[key] = item
    return result


def _usage_mapping(value: object) -> tuple[str, Optional[dict[str, int]]]:
    if value is None:
        return "not_collected", None
    if not isinstance(value, Mapping):
        return "unknown", None
    if value.get("state") != "confirmed":
        if value.get("state") == "not_collected":
            return "not_collected", None
        return "unknown", None
    server_php_id = value.get("server_php_id")
    web_count = value.get("web_count")
    if (
        isinstance(server_php_id, bool)
        or not isinstance(server_php_id, int)
        or server_php_id <= 0
        or isinstance(web_count, bool)
        or not isinstance(web_count, int)
        or web_count < 0
    ):
        return "unknown", None
    return "confirmed", {
        "server_php_id": server_php_id,
        "web_count": web_count,
    }


def _validate_export(value: Mapping[str, Any]) -> dict[str, Any]:
    if value.get("schema") != EXPORT_SCHEMA:
        raise ISPConfigExportBlocked("export_schema_invalid")
    for key in ("read_only", "apply_supported", "writes_performed"):
        expected = key == "read_only"
        if value.get(key) is not expected:
            raise ISPConfigExportBlocked(f"export_{key}_flag_invalid")

    def walk(item: object, path: str = "export") -> None:
        if isinstance(item, Mapping):
            for key, child in item.items():
                if isinstance(key, str) and key.lower() in _FORBIDDEN_KEYS:
                    raise ISPConfigExportBlocked(f"{path}.{key}_is_not_allowed")
                walk(child, f"{path}.{key}")
        elif isinstance(item, list):
            for index, child in enumerate(item):
                walk(child, f"{path}[{index}]")
        elif isinstance(item, str) and ("<?php" in item or "password=" in item.lower()):
            raise ISPConfigExportBlocked(f"{path}_contains_configuration_content")

    walk(value)
    if type(value.get("dbispconfig_access")) is not bool:
        raise ISPConfigExportBlocked("export_dbispconfig_access_flag_invalid")
    return dict(value)


def build_ispconfig_export(
    inventory: Mapping[str, Any],
    target_version: str,
    usage_mapping: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Build a sanitized, review-only export for one observed FPM runtime."""

    ispconfig = inventory.get("ispconfig")
    if not isinstance(ispconfig, Mapping) or ispconfig.get("state") != "confirmed-present":
        raise ISPConfigExportBlocked("ispconfig_not_confirmed_present")
    version = minor_version(target_version)
    if version is None:
        raise ISPConfigExportBlocked("target_php_version_invalid")

    installations = inventory.get("installations", [])
    cli: Optional[Mapping[str, Any]] = None
    if isinstance(installations, list):
        for item in installations:
            if not isinstance(item, Mapping):
                continue
            if (
                item.get("sapi") == "cli"
                and minor_version(item.get("version")) == version
                and item.get("status") == "observed"
            ):
                cli = item
                break
    if cli is None:
        raise ISPConfigExportBlocked("target_cli_observation_missing")

    services = inventory.get("services", [])
    service: Optional[Mapping[str, Any]] = None
    if isinstance(services, list):
        for item in services:
            if not isinstance(item, Mapping):
                continue
            if (
                minor_version(item.get("php_version")) == version
                and item.get("state") == "active"
            ):
                service = item
                break
    if service is None:
        raise ISPConfigExportBlocked("target_fpm_service_not_active")

    pools = inventory.get("pools", [])
    selected_pools: list[Mapping[str, Any]] = []
    if isinstance(pools, list):
        for item in pools:
            if not isinstance(item, Mapping) or minor_version(item.get("php_version")) != version:
                continue
            listen = item.get("listen")
            if not isinstance(listen, Mapping) or listen.get("state") == "not_observed":
                continue
            selected_pools.append(item)
    if not selected_pools:
        raise ISPConfigExportBlocked("target_fpm_pool_socket_missing")

    state, mapping = _usage_mapping(usage_mapping)
    if usage_mapping is None:
        # The inventory summary is intentionally not treated as a version map;
        # without an authorized provider this remains not_collected.
        inventory_usage = ispconfig.get("web_pool_usage")
        if isinstance(inventory_usage, Mapping) and inventory_usage.get("state") == "unknown":
            state = "unknown"
    usage: dict[str, Any] = {"state": state}
    if mapping is not None:
        usage.update(mapping)

    export_pools: list[dict[str, Any]] = []
    for item in selected_pools:
        config = _absolute_path(item.get("config"), "pool.config")
        canonical_config = _absolute_path(item.get("canonical_config", config), "pool.canonical_config")
        listen = item.get("listen")
        if not isinstance(listen, Mapping):
            raise ISPConfigExportBlocked("pool_listen_metadata_invalid")
        export_pools.append(
            {
                "name": str(item.get("name") or "unknown")[:128],
                "config": config,
                "canonical_config": canonical_config,
                "listen": deepcopy(dict(listen)),
                "management_owner": str(item.get("management_owner") or "unknown")[:64],
                "ownership_evidence": str(item.get("ownership_evidence") or "unknown")[:128],
            }
        )

    service_path = _absolute_path(service.get("path"), "service")
    service_export: dict[str, Any] = {
        "unit": str(service.get("unit") or "")[:256],
        "path": service_path,
        "canonical_path": _absolute_path(service.get("canonical_path", service_path), "service.canonical"),
        "php_version": version,
        "state": "active",
        "state_source": str(service.get("state_source") or "unknown")[:64],
        "systemd_observation": _safe_observation(service.get("systemd_observation")),
    }
    fragment = service_export["systemd_observation"].get("fragment_path")
    if fragment is not None and not fragment.startswith("/"):
        service_export["systemd_observation"].pop("fragment_path", None)
    cli_binary = _absolute_path(cli.get("binary"), "cli.binary")
    cli_export = {
        "binary": cli_binary,
        "canonical_binary": _absolute_path(cli.get("canonical_binary", cli_binary), "cli.canonical_binary"),
        "version": str(cli.get("version") or "")[:64],
        "provenance": str(cli.get("provenance") or "unknown")[:64],
        "ini": _safe_ini(cli.get("ini")),
    }
    export: dict[str, Any] = {
        "schema": EXPORT_SCHEMA,
        "read_only": True,
        "apply_supported": False,
        "writes_performed": False,
        "dbispconfig_access": False,
        "authority": "ispconfig",
        "target": {"php_version": version, "sapi": "fpm"},
        "cli": cli_export,
        "fpm_service": service_export,
        "pools": export_pools,
        "mapping": usage,
        "mapping_proof": (
            "server_php_id_web_count_confirmed"
            if state == "confirmed"
            else "not_collected_without_authorized_mapping"
            if state == "not_collected"
            else "mapping_unknown"
        ),
        "next_step": "review_only_no_ispconfig_apply",
    }
    return _validate_export(export)


def select_installation(inventory: dict[str, Any], selector: str) -> InstallationUsage:
    """A bare minor only works when one installation has been observed."""
    managed = selector.startswith("m")
    system = selector.startswith("apt:")
    version = minor_version(selector[1:] if managed else selector[4:] if system else selector)
    possibilities = [
        usage for usage in read_installation_usage(inventory)
        if usage.installation.series == version
        and (not managed or usage.installation.managed) and (not system or not usage.installation.managed)
    ]
    if len(possibilities) != 1:
        raise ISPConfigExportBlocked("target_ambiguous_or_missing_use_mX.Y_or_apt:X.Y")
    return possibilities[0]


def export_installation(usage: InstallationUsage, form: RegistrationForm | None = None) -> dict[str, Any]:
    """Use one verified installation for paths, registered ID and site counts."""
    view = usage.installation
    row = usage.registration.observed
    mapping = None
    if usage.registration.state == "registered" and row is not None and usage.ispconfig_webs is not None:
        mapping = {"state": "confirmed", "server_php_id": row.record_id, "web_count": usage.ispconfig_webs}
    export = build_ispconfig_export({
        "ispconfig": {"state": usage.ispconfig_state},
        "installations": view.binaries, "services": view.services, "pools": view.pools,
    }, view.series, mapping)
    proposal = form or registration_form(usage)
    export["ispconfig_registration"] = proposal.export()
    export["dbispconfig_access"] = proposal.server is not None
    return _validate_export(export)


def render_export_yaml(export: Mapping[str, Any]) -> str:
    """Render the already-validated export with a safe YAML dumper."""

    _validate_export(export)
    try:
        import yaml
    except ImportError as exc:
        raise ISPConfigExportBlocked("PyYAML_is_required_for_yaml_export") from exc
    return yaml.safe_dump(dict(export), sort_keys=False, allow_unicode=True)
