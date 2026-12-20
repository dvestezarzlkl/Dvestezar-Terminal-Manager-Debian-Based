"""Validation and loading of the versioned PHP runtime template.

The template is deliberately a capability description.  It can describe a
runtime, its ABI policy and optional client/media capabilities, but it cannot
contain package-manager commands, shell fragments or an Apply recipe.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
from typing import Any, Mapping, Optional


TEMPLATE_SCHEMA = "phpsys-template/v1"
MAX_TEMPLATE_BYTES = 128 * 1024
_VERSION_RE = re.compile(r"^\d+\.\d+$")
_FORBIDDEN_KEYS = frozenset(
    {
        "apt",
        "apt-get",
        "apt_get",
        "command",
        "commands",
        "exec",
        "exec_command",
        "install_command",
        "shell",
        "shell_command",
    }
)


class TemplateValidationError(ValueError):
    """Raised when a template is not an allowed capability description."""


def _mapping(value: object, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TemplateValidationError(f"{path} must be a mapping")
    for key in value:
        if not isinstance(key, str):
            raise TemplateValidationError(f"{path} contains a non-string key")
    return value  # type: ignore[return-value]


def _keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    optional: set[str],
    path: str,
) -> None:
    actual = set(value)
    missing = required - actual
    unknown = actual - required - optional
    if missing:
        raise TemplateValidationError(
            f"{path} is missing: {', '.join(sorted(missing))}"
        )
    if unknown:
        raise TemplateValidationError(
            f"{path} has unsupported keys: {', '.join(sorted(unknown))}"
        )


def _reject_unsafe_keys(value: object, path: str = "template") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise TemplateValidationError(f"{path} contains a non-string key")
            if key.lower() in _FORBIDDEN_KEYS:
                raise TemplateValidationError(f"{path}.{key} is not allowed")
            _reject_unsafe_keys(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_unsafe_keys(child, f"{path}[{index}]")


def _text(value: object, path: str, *, pattern: Optional[re.Pattern[str]] = None) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise TemplateValidationError(f"{path} must be a bounded non-empty string")
    result = value.strip()
    if pattern is not None and pattern.fullmatch(result) is None:
        raise TemplateValidationError(f"{path} has an invalid value")
    return result


def _boolean(value: object, path: str) -> bool:
    if not isinstance(value, bool):
        raise TemplateValidationError(f"{path} must be boolean")
    return value


def _version_tuple(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


def _normalise_target(value: object) -> dict[str, Any]:
    target = _mapping(value, "target")
    _keys(
        target,
        required={"os", "arch", "abi"},
        optional=set(),
        path="target",
    )
    operating_system = _mapping(target["os"], "target.os")
    _keys(
        operating_system,
        required={"id", "min_version"},
        optional=set(),
        path="target.os",
    )
    os_id = _text(operating_system["id"], "target.os.id", pattern=re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$"))
    min_version = _text(
        operating_system["min_version"],
        "target.os.min_version",
        pattern=re.compile(r"^\d+(?:\.\d+){1,2}$"),
    )
    architectures = target["arch"]
    if not isinstance(architectures, list) or not architectures:
        raise TemplateValidationError("target.arch must be a non-empty list")
    normalised_arch = [
        _text(item, "target.arch[]", pattern=re.compile(r"^[A-Za-z0-9_.-]{1,32}$"))
        for item in architectures
    ]
    abi = _mapping(target["abi"], "target.abi")
    _keys(
        abi,
        required={"policy", "sapis"},
        optional=set(),
        path="target.abi",
    )
    policy = _text(abi["policy"], "target.abi.policy")
    if policy != "match_observed":
        raise TemplateValidationError("target.abi.policy must be match_observed")
    sapis = abi["sapis"]
    if not isinstance(sapis, list) or not sapis or any(item not in {"cli", "fpm"} for item in sapis):
        raise TemplateValidationError("target.abi.sapis must contain cli and/or fpm")
    return {
        "os": {"id": os_id, "min_version": min_version},
        "arch": normalised_arch,
        "abi": {"policy": policy, "sapis": list(dict.fromkeys(sapis))},
    }


def _normalise_catalog(value: object) -> dict[str, dict[str, str]]:
    catalog = _mapping(value, "catalog")
    result: dict[str, dict[str, str]] = {}
    for version, raw_record in catalog.items():
        if _VERSION_RE.fullmatch(version) is None:
            raise TemplateValidationError(f"catalog.{version} is not a PHP minor version")
        record = _mapping(raw_record, f"catalog.{version}")
        _keys(
            record,
            required={"lifecycle", "support"},
            optional=set(),
            path=f"catalog.{version}",
        )
        lifecycle = _text(record["lifecycle"], f"catalog.{version}.lifecycle")
        support = _text(record["support"], f"catalog.{version}.support")
        if lifecycle not in {"legacy", "supported"}:
            raise TemplateValidationError(f"catalog.{version}.lifecycle is invalid")
        result[version] = {"lifecycle": lifecycle, "support": support}
    required_versions = {"7.4", "8.2", "8.3", "8.4", "8.5", "8.6"}
    if not required_versions.issubset(result):
        missing = required_versions - set(result)
        raise TemplateValidationError(
            f"catalog is missing required versions: {', '.join(sorted(missing))}"
        )
    if result["7.4"]["lifecycle"] != "legacy":
        raise TemplateValidationError("catalog.7.4 must be explicitly legacy")
    for version in required_versions - {"7.4"}:
        if result[version]["lifecycle"] != "supported":
            raise TemplateValidationError(f"catalog.{version} must be supported")
    return dict(sorted(result.items(), key=lambda item: _version_tuple(item[0])))


def _normalise_capabilities(value: object) -> dict[str, dict[str, Any]]:
    capabilities = _mapping(value, "capability_set.capabilities")
    result: dict[str, dict[str, Any]] = {}
    for name, raw_spec in capabilities.items():
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", name):
            raise TemplateValidationError(f"capability name {name!r} is invalid")
        spec = _mapping(raw_spec, f"capability {name}")
        required = {"kind", "default"}
        optional = {"module", "client_only", "dev_only", "service", "requires", "tools", "selection"}
        _keys(spec, required=required, optional=optional, path=f"capability {name}")
        kind = _text(spec["kind"], f"capability {name}.kind")
        if kind not in {"php_extension", "media_tools"}:
            raise TemplateValidationError(f"capability {name}.kind is invalid")
        default = _boolean(spec["default"], f"capability {name}.default")
        normalised: dict[str, Any] = {"kind": kind, "default": default}
        if kind == "php_extension":
            module = _text(spec.get("module"), f"capability {name}.module", pattern=re.compile(r"^[A-Za-z][A-Za-z0-9_+-]{0,63}$"))
            normalised["module"] = module
            normalised["client_only"] = _boolean(spec.get("client_only", False), f"capability {name}.client_only")
            normalised["dev_only"] = _boolean(spec.get("dev_only", False), f"capability {name}.dev_only")
            if "service" in spec:
                service = _mapping(spec["service"], f"capability {name}.service")
                _keys(service, required={"mode", "protocol"}, optional=set(), path=f"capability {name}.service")
                mode = _text(service["mode"], f"capability {name}.service.mode")
                protocol = _text(service["protocol"], f"capability {name}.service.protocol")
                if mode != "local_or_remote":
                    raise TemplateValidationError(f"capability {name}.service.mode is invalid")
                normalised["service"] = {"mode": mode, "protocol": protocol}
            if "requires" in spec:
                requirements = spec["requires"]
                if not isinstance(requirements, list) or not requirements:
                    raise TemplateValidationError(f"capability {name}.requires must be a non-empty list")
                normalised_requirements = []
                for index, raw_requirement in enumerate(requirements):
                    requirement = _mapping(raw_requirement, f"capability {name}.requires[{index}]")
                    _keys(requirement, required={"kind", "name", "abi"}, optional=set(), path=f"capability {name}.requires[{index}]")
                    normalised_requirements.append(
                        {
                            "kind": _text(requirement["kind"], f"capability {name}.requires[{index}].kind"),
                            "name": _text(requirement["name"], f"capability {name}.requires[{index}].name"),
                            "abi": _text(requirement["abi"], f"capability {name}.requires[{index}].abi"),
                        }
                    )
                normalised["requires"] = normalised_requirements
        else:
            tools = spec.get("tools")
            if not isinstance(tools, list) or set(tools) != {"ffmpeg", "ffprobe"}:
                raise TemplateValidationError(f"capability {name}.tools must contain ffmpeg and ffprobe")
            normalised["tools"] = list(tools)
            selection = _text(spec.get("selection"), f"capability {name}.selection")
            if selection != "transcode":
                raise TemplateValidationError(f"capability {name}.selection must be transcode")
            normalised["selection"] = selection
        result[name] = normalised
    required = {"redis", "memcached", "xdebug", "imagick", "media_mpeg"}
    if not required <= result.keys() or not result.keys() <= required | {"apcu"}:
        raise TemplateValidationError(
            "web_runtime must define redis, memcached, xdebug, imagick and media_mpeg; APCu is optional"
        )
    return dict(sorted(result.items()))


def _normalise_capability_sets(value: object) -> dict[str, dict[str, Any]]:
    sets = _mapping(value, "capability_sets")
    result: dict[str, dict[str, Any]] = {}
    for name, raw_set in sets.items():
        set_value = _mapping(raw_set, f"capability_sets.{name}")
        _keys(set_value, required={"capabilities"}, optional=set(), path=f"capability_sets.{name}")
        result[name] = {"capabilities": _normalise_capabilities(set_value["capabilities"])}
    if "web_runtime" not in result:
        raise TemplateValidationError("capability_sets.web_runtime is required")
    return result


def _normalise_profiles(value: object, catalog: Mapping[str, Any], capability_sets: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    profiles = _mapping(value, "profiles")
    result: dict[str, dict[str, Any]] = {}
    for version, raw_profile in profiles.items():
        if _VERSION_RE.fullmatch(version) is None:
            raise TemplateValidationError(f"profiles.{version} is not a PHP minor version")
        profile = _mapping(raw_profile, f"profiles.{version}")
        _keys(
            profile,
            required={"catalog_version", "capability_set", "build"},
            optional=set(),
            path=f"profiles.{version}",
        )
        catalog_version = _text(profile["catalog_version"], f"profiles.{version}.catalog_version", pattern=_VERSION_RE)
        if catalog_version != version or catalog_version not in catalog:
            raise TemplateValidationError(f"profiles.{version}.catalog_version must match its profile")
        capability_set = _text(profile["capability_set"], f"profiles.{version}.capability_set")
        if capability_set not in capability_sets:
            raise TemplateValidationError(f"profiles.{version}.capability_set is unknown")
        build = _mapping(profile["build"], f"profiles.{version}.build")
        _keys(build, required={"origin", "root", "layout"}, optional=set(), path=f"profiles.{version}.build")
        origin = _text(build["origin"], f"profiles.{version}.build.origin")
        root = _text(build["root"], f"profiles.{version}.build.root")
        layout = _text(build["layout"], f"profiles.{version}.build.layout")
        if origin != "phpsys" or root != "/opt/phpsys":
            raise TemplateValidationError(f"profiles.{version}.build must use the phpsys root")
        result[version] = {
            "catalog_version": catalog_version,
            "capability_set": capability_set,
            "build": {"origin": origin, "root": root, "layout": layout},
            "capabilities": deepcopy(capability_sets[capability_set]["capabilities"]),
        }
    for version in ("8.5", "8.6"):
        if version not in result:
            raise TemplateValidationError(f"profiles.{version} is required")
    if result["8.5"]["capabilities"] != result["8.6"]["capabilities"]:
        raise TemplateValidationError("8.5 and 8.6 must use the same capability template")
    return dict(sorted(result.items(), key=lambda item: _version_tuple(item[0])))


def validate_template(value: object) -> dict[str, Any]:
    """Validate and return a normalized, command-free template."""

    _reject_unsafe_keys(value)
    template = _mapping(value, "template")
    _keys(
        template,
        required={"schema", "template_id", "revision", "target", "catalog", "capability_sets", "profiles"},
        optional=set(),
        path="template",
    )
    if template["schema"] != TEMPLATE_SCHEMA:
        raise TemplateValidationError("template.schema is unsupported")
    template_id = _text(template["template_id"], "template.template_id", pattern=re.compile(r"^[a-z][a-z0-9._-]{2,63}$"))
    revision = template["revision"]
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise TemplateValidationError("template.revision must be a positive integer")
    target = _normalise_target(template["target"])
    catalog = _normalise_catalog(template["catalog"])
    capability_sets = _normalise_capability_sets(template["capability_sets"])
    profiles = _normalise_profiles(template["profiles"], catalog, capability_sets)
    return {
        "schema": TEMPLATE_SCHEMA,
        "template_id": template_id,
        "revision": revision,
        "target": target,
        "catalog": catalog,
        "capability_sets": capability_sets,
        "profiles": profiles,
    }


def load_template(path: str | Path) -> dict[str, Any]:
    """Load a bounded YAML template using PyYAML's safe loader."""

    template_path = Path(path)
    try:
        with template_path.open("rb") as handle:
            data = handle.read(MAX_TEMPLATE_BYTES + 1)
    except OSError as exc:
        raise TemplateValidationError(f"template_read_failed:{exc.__class__.__name__}") from exc
    if len(data) > MAX_TEMPLATE_BYTES:
        raise TemplateValidationError("template_too_large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TemplateValidationError("template_not_utf8") from exc
    try:
        import yaml
    except ImportError as exc:
        raise TemplateValidationError("PyYAML_is_required_for_yaml_templates") from exc
    try:
        loaded = yaml.safe_load(text)
    except Exception as exc:
        raise TemplateValidationError("template_yaml_invalid") from exc
    return validate_template(loaded)


def default_template_path() -> Path:
    return Path(__file__).with_name("templates") / "php-runtime.yaml"
