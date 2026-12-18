"""Platform and PHP-version selection for the read-only PHP Manager plan."""

from __future__ import annotations

from copy import deepcopy
import platform as platform_module
from pathlib import Path
import re
from typing import Any, Mapping, Optional


MAX_OS_RELEASE_BYTES = 16 * 1024
_MINOR_RE = re.compile(r"^(\d+)\.(\d+)(?:\.\d+)?(?:[-+].*)?$")
_OS_RELEASE_KEY = re.compile(r"^[A-Z][A-Z0-9_]+$")


class PlatformMismatchError(ValueError):
    """The selected template does not match the observed platform."""


class VersionSelectionError(ValueError):
    """A requested PHP minor version cannot be selected safely."""


def minor_version(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    match = _MINOR_RE.fullmatch(value.strip())
    if not match:
        return None
    return f"{int(match.group(1))}.{int(match.group(2))}"


def _version_tuple(value: str) -> tuple[int, int, int]:
    parts = [int(item) for item in value.split(".")]
    parts.extend([0] * (3 - len(parts)))
    return tuple(parts[:3])  # type: ignore[return-value]


def _unquote_os_release(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        value = value[1:-1]
    return value


def detect_platform(
    os_release_path: str | Path = "/etc/os-release",
    *,
    machine: Optional[str] = None,
) -> dict[str, str]:
    """Read only the bounded identity fields needed for template matching."""

    values: dict[str, str] = {}
    try:
        with Path(os_release_path).open("rb") as handle:
            data = handle.read(MAX_OS_RELEASE_BYTES + 1)
    except OSError as exc:
        raise PlatformMismatchError("os_release_unavailable") from exc
    if len(data) > MAX_OS_RELEASE_BYTES:
        raise PlatformMismatchError("os_release_too_large")
    for raw_line in data.decode("utf-8", errors="replace").splitlines():
        key, separator, raw_value = raw_line.partition("=")
        if not separator or _OS_RELEASE_KEY.fullmatch(key) is None:
            continue
        value = _unquote_os_release(raw_value)
        if len(value) <= 128:
            values[key] = value
    os_id = values.get("ID")
    version_id = values.get("VERSION_ID")
    if not os_id or not version_id:
        raise PlatformMismatchError("os_release_identity_incomplete")
    arch = (machine or platform_module.machine()).strip()
    if not arch or len(arch) > 64:
        raise PlatformMismatchError("architecture_unavailable")
    return {
        "os_id": os_id.lower(),
        "version_id": version_id,
        "codename": values.get("VERSION_CODENAME", ""),
        "arch": arch,
    }


def normalize_platform(value: Mapping[str, Any]) -> dict[str, str]:
    required = {"os_id", "version_id", "arch"}
    if not isinstance(value, Mapping) or not required.issubset(value):
        raise PlatformMismatchError("platform_identity_incomplete")
    result: dict[str, str] = {}
    for key in required:
        item = value.get(key)
        if not isinstance(item, str) or not item.strip() or len(item) > 128:
            raise PlatformMismatchError(f"platform_{key}_invalid")
        result[key] = item.strip()
    result["os_id"] = result["os_id"].lower()
    result["codename"] = str(value.get("codename") or "")[:128]
    return result


def ensure_platform_compatible(
    template: Mapping[str, Any],
    platform: Mapping[str, Any],
) -> dict[str, str]:
    observed = normalize_platform(platform)
    target = template["target"]
    target_os = target["os"]
    if observed["os_id"] != target_os["id"]:
        raise PlatformMismatchError(
            f"os_mismatch:{observed['os_id']}!={target_os['id']}"
        )
    if _version_tuple(observed["version_id"]) < _version_tuple(target_os["min_version"]):
        raise PlatformMismatchError("os_version_below_template_minimum")
    if observed["arch"] not in target["arch"]:
        raise PlatformMismatchError(
            f"architecture_mismatch:{observed['arch']}"
        )
    return observed


def _safe_installation(item: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in (
        "binary",
        "canonical_binary",
        "sapi",
        "version",
        "status",
        "provenance",
        "abi",
        "ini",
    ):
        value = item.get(key)
        if key == "ini" and isinstance(value, Mapping):
            safe_ini = {}
            for ini_key in (
                "Loaded Configuration File",
                "Scan for additional .ini files in",
            ):
                ini_value = value.get(ini_key)
                if isinstance(ini_value, str) and len(ini_value) <= 512:
                    safe_ini[ini_key] = ini_value
            result[key] = safe_ini
        elif key == "abi" and isinstance(value, Mapping):
            result[key] = {
                abi_key: str(abi_value)
                for abi_key, abi_value in value.items()
                if abi_key in {
                    "php_api",
                    "php_extension_build",
                    "zend_extension_build",
                    "extension_dir",
                }
                and isinstance(abi_value, str)
                and len(abi_value) <= 512
            }
        elif isinstance(value, (str, int, float, bool)):
            result[key] = value
    modules = item.get("modules")
    if isinstance(modules, Mapping):
        flattened: list[str] = []
        for section in ("PHP Modules", "Zend Modules"):
            values = modules.get(section)
            if isinstance(values, list):
                flattened.extend(
                    value.strip()
                    for value in values
                    if isinstance(value, str) and value.strip() and len(value) <= 128
                )
        result["modules"] = sorted(set(flattened))
    return result


def collect_observed_versions(inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Reduce a discovery inventory to bounded version/ABI observations."""

    if "versions" in inventory and isinstance(inventory.get("versions"), Mapping):
        return deepcopy(dict(inventory["versions"]))
    versions: dict[str, dict[str, Any]] = {}

    def record(version_value: object, *, installation: Optional[Mapping[str, Any]] = None) -> None:
        version = minor_version(version_value)
        if version is None:
            return
        bucket = versions.setdefault(
            version,
            {
                "cli_installations": [],
                "fpm_installations": [],
                "services": [],
                "modules": [],
                "abis": [],
                "libraries": {},
                "tools": {},
            },
        )
        if installation is not None:
            safe = _safe_installation(installation)
            sapi = installation.get("sapi")
            if sapi == "fpm":
                bucket["fpm_installations"].append(safe)
            elif sapi == "cli":
                bucket["cli_installations"].append(safe)
            modules = safe.get("modules", [])
            bucket["modules"] = sorted(set(bucket["modules"]) | set(modules))
            abi = safe.get("abi")
            if isinstance(abi, Mapping) and abi:
                bucket["abis"].append(dict(abi))

    installations = inventory.get("installations", [])
    if isinstance(installations, list):
        for item in installations:
            if isinstance(item, Mapping):
                record(item.get("version"), installation=item)
    services = inventory.get("services", [])
    if isinstance(services, list):
        for service in services:
            if not isinstance(service, Mapping):
                continue
            version = minor_version(service.get("php_version"))
            if version is None:
                continue
            bucket = versions.setdefault(
                version,
                {
                    "cli_installations": [],
                    "fpm_installations": [],
                    "services": [],
                    "modules": [],
                    "abis": [],
                    "libraries": {},
                    "tools": {},
                },
            )
            safe_service = {
                key: value
                for key, value in service.items()
                if key
                in {
                    "unit",
                    "path",
                    "canonical_path",
                    "php_version",
                    "state",
                    "state_source",
                    "management_owner",
                    "systemd_observation",
                }
                and isinstance(value, (str, int, float, bool, Mapping))
            }
            bucket["services"].append(safe_service)
    return versions


def _selected_observation(observed: Mapping[str, Any], version: str) -> dict[str, Any]:
    raw = observed.get(version, {})
    if not isinstance(raw, Mapping):
        return {
            "cli_installations": [],
            "fpm_installations": [],
            "services": [],
            "modules": [],
            "abis": [],
            "libraries": {},
            "tools": {},
        }
    result = {
        "cli_installations": list(raw.get("cli_installations", [])) if isinstance(raw.get("cli_installations", []), list) else [],
        "fpm_installations": list(raw.get("fpm_installations", [])) if isinstance(raw.get("fpm_installations", []), list) else [],
        "services": list(raw.get("services", [])) if isinstance(raw.get("services", []), list) else [],
        "modules": sorted(
            {
                value
                for value in raw.get("modules", [])
                if isinstance(value, str) and value
            }
        )
        if isinstance(raw.get("modules", []), list)
        else [],
        "abis": list(raw.get("abis", [])) if isinstance(raw.get("abis", []), list) else [],
        "libraries": deepcopy(dict(raw.get("libraries", {}))) if isinstance(raw.get("libraries", {}), Mapping) else {},
        "tools": dict(raw.get("tools", {})) if isinstance(raw.get("tools", {}), Mapping) else {},
    }
    return result


def select_version(
    template: Mapping[str, Any],
    requested_version: str,
    platform: Mapping[str, Any],
    observed: Mapping[str, Any],
    *,
    allow_legacy: bool = False,
) -> dict[str, Any]:
    """Select a catalog version only after platform and ABI evidence checks."""

    compatible_platform = ensure_platform_compatible(template, platform)
    version = minor_version(requested_version)
    if version is None or version not in template["catalog"]:
        raise VersionSelectionError(f"version_not_in_template:{requested_version}")
    catalog_record = template["catalog"][version]
    if catalog_record["lifecycle"] == "legacy" and not allow_legacy:
        raise VersionSelectionError("legacy_version_requires_explicit_opt_in")
    observed_versions = (
        collect_observed_versions(observed)
        if "installations" in observed or "services" in observed
        else observed
    )
    observation = _selected_observation(observed_versions, version)
    has_runtime = bool(
        observation["cli_installations"]
        or observation["fpm_installations"]
        or observation["services"]
    )
    has_abi = any(
        isinstance(abi, Mapping) and bool(abi)
        for abi in observation["abis"]
    )
    profile = template["profiles"].get(version)
    if not has_runtime:
        status = "requires_build_and_abi_verification"
    elif not has_abi:
        status = "requires_abi_verification"
    else:
        status = "observed"
    if profile is None and not has_runtime:
        status = "no_build_profile"
    return {
        "version": version,
        "requested_version": requested_version,
        "lifecycle": catalog_record["lifecycle"],
        "support": catalog_record["support"],
        "status": status,
        "profile_available": profile is not None,
        "build": deepcopy(profile["build"]) if profile is not None else None,
        "capability_set": profile["capability_set"] if profile is not None else None,
        "platform": compatible_platform,
        "observed": observation,
    }
