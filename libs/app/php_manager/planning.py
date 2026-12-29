"""Pure dependency planning for one PHP runtime installation.

This module produces review data only.  It has no package-manager, service,
database or filesystem mutation path.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping, Optional

from .catalog import select_version


PLAN_SCHEMA = "phpsys-plan/v1"


class DependencyPlanError(ValueError):
    """The requested capability set cannot be represented safely."""


def _requested_capabilities(
    specs: Mapping[str, Mapping[str, Any]],
    requested: Optional[object],
) -> dict[str, bool]:
    if requested is None:
        raw: Mapping[str, Any] = {}
    elif isinstance(requested, (list, tuple, set)):
        raw = {item: True for item in requested if isinstance(item, str)}
        if len(raw) != len(requested):
            raise DependencyPlanError("capability_names_must_be_strings")
    elif isinstance(requested, Mapping):
        raw = requested
    else:
        raise DependencyPlanError("requested_capabilities_must_be_mapping_or_list")
    unknown = set(raw) - set(specs)
    if unknown:
        raise DependencyPlanError(
            f"unknown_capabilities:{','.join(sorted(str(item) for item in unknown))}"
        )
    result: dict[str, bool] = {}
    for name, spec in specs.items():
        value = raw.get(name, spec.get("default", False))
        if spec["kind"] == "media_tools" and isinstance(value, Mapping):
            value = value.get("transcode", False)
        if not isinstance(value, bool):
            raise DependencyPlanError(f"capability_{name}_must_be_boolean")
        result[name] = value
    return result


def _library_evidence(observed: Mapping[str, Any], name: str) -> Optional[Mapping[str, Any]]:
    libraries = observed.get("libraries", {})
    if not isinstance(libraries, Mapping):
        return None
    value = libraries.get(name)
    if isinstance(value, Mapping) and value.get("state") in ("observed", "verified"):
        return value
    if value is True:
        return {"state": "observed"}
    return None


def _php_extension_dependency(
    name: str,
    spec: Mapping[str, Any],
    requested: bool,
    observed: Mapping[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    module = spec["module"]
    warnings: list[str] = []
    dependency: dict[str, Any] = {
        "capability": name,
        "kind": "php_extension",
        "module": module,
        "requested": requested,
        "client_only": bool(spec.get("client_only", False)),
    }
    if "service" in spec:
        dependency["service"] = deepcopy(spec["service"])
    if spec.get("dev_only"):
        dependency["dev_only"] = True
        warnings.append(f"{name}:development_only_opt_in")
    if not requested:
        dependency["status"] = "disabled_by_policy"
        return dependency, warnings
    modules = observed.get("modules", [])
    module_observed = isinstance(modules, list) and module in modules
    requirements = spec.get("requires", [])
    if requirements:
        requirement_results = []
        all_observed = True
        for requirement in requirements:
            evidence = _library_evidence(observed, requirement["name"])
            item = {
                "kind": requirement["kind"],
                "name": requirement["name"],
                "abi_policy": requirement["abi"],
                "status": "observed" if evidence is not None else "needs_abi_verification",
            }
            if evidence is None:
                all_observed = False
            else:
                item["evidence"] = deepcopy(dict(evidence))
            requirement_results.append(item)
        dependency["requirements"] = requirement_results
        if not all_observed:
            warnings.append(f"{name}:library_abi_must_match_runtime")
            if module_observed:
                dependency["status"] = "needs_abi_verification"
                return dependency, warnings
    if not module_observed:
        dependency["status"] = "missing"
        dependency["evidence"] = "target_runtime_module_not_observed"
        return dependency, warnings
    dependency["status"] = "observed"
    dependency["evidence"] = "target_runtime_module_observed"
    return dependency, warnings


def _media_dependencies(
    name: str,
    spec: Mapping[str, Any],
    requested: bool,
    observed: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    dependencies: list[dict[str, Any]] = []
    warnings: list[str] = []
    tools = observed.get("tools", {})
    if not isinstance(tools, Mapping):
        tools = {}
    for tool in spec["tools"]:
        evidence = tools.get(tool)
        tool_observed = evidence is True or (
            isinstance(evidence, Mapping) and evidence.get("state") == "observed"
        )
        dependency: dict[str, Any] = {
            "capability": name,
            "kind": "media_tool",
            "tool": tool,
            "requested": requested,
            "status": "disabled_by_policy" if not requested else "observed" if tool_observed else "missing",
        }
        if requested and tool_observed:
            dependency["evidence"] = deepcopy(dict(evidence)) if isinstance(evidence, Mapping) else "observed"
        elif requested:
            dependency["evidence"] = "tool_not_observed"
        dependencies.append(dependency)
    if requested:
        missing = [item["tool"] for item in dependencies if item["status"] == "missing"]
        if missing:
            warnings.append(f"{name}:missing_tools:{','.join(missing)}")
    return dependencies, warnings


def validate_plan(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the public plan contract and reject mutation-shaped fields."""

    if plan.get("schema") != PLAN_SCHEMA:
        raise DependencyPlanError("plan_schema_invalid")
    for key in ("read_only", "apply_supported", "writes_performed", "dbispconfig_access"):
        if plan.get(key) is not (key == "read_only"):
            raise DependencyPlanError(f"plan_{key}_flag_invalid")
    forbidden = {"apt", "apt_get", "command", "commands", "shell", "exec", "sql"}

    def walk(value: object, path: str = "plan") -> None:
        if isinstance(value, Mapping):
            for key, child in value.items():
                if isinstance(key, str) and key.lower() in forbidden:
                    raise DependencyPlanError(f"{path}.{key}_is_not_allowed")
                walk(child, f"{path}.{key}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{path}[{index}]")

    walk(plan)
    return dict(plan)


def build_dependency_plan(
    template: Mapping[str, Any],
    requested_version: str,
    platform: Mapping[str, Any],
    observed: Mapping[str, Any],
    requested_capabilities: Optional[object] = None,
    *,
    allow_legacy: bool = False,
) -> dict[str, Any]:
    """Build a deterministic, non-mutating plan for one PHP minor version."""

    selection = select_version(
        template,
        requested_version,
        platform,
        observed,
        allow_legacy=allow_legacy,
    )
    profile_name = selection.get("capability_set") or "web_runtime"
    capability_sets = template.get("capability_sets", {})
    capability_set = capability_sets.get(profile_name) if isinstance(capability_sets, Mapping) else None
    if not isinstance(capability_set, Mapping):
        raise DependencyPlanError("capability_set_unavailable")
    specs = capability_set.get("capabilities")
    if not isinstance(specs, Mapping):
        raise DependencyPlanError("capability_definitions_unavailable")
    requested = _requested_capabilities(specs, requested_capabilities)
    selected_observed = selection["observed"]
    dependencies: list[dict[str, Any]] = []
    warnings: list[str] = []
    for name, spec in specs.items():
        if spec["kind"] == "php_extension":
            dependency, new_warnings = _php_extension_dependency(
                name,
                spec,
                requested[name],
                selected_observed,
            )
            dependencies.append(dependency)
            warnings.extend(new_warnings)
        else:
            media, new_warnings = _media_dependencies(
                name,
                spec,
                requested[name],
                selected_observed,
            )
            dependencies.extend(media)
            warnings.extend(new_warnings)
    requested_statuses = [
        item["status"]
        for item in dependencies
        if item["requested"]
    ]
    dependency_blocked = any(
        status in {"missing", "needs_abi_verification"}
        for status in requested_statuses
    )
    plan_status = (
        "blocked"
        if selection["status"] != "observed"
        or dependency_blocked
        else "ready_for_review"
    )
    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "read_only": True,
        "apply_supported": False,
        "writes_performed": False,
        "dbispconfig_access": False,
        "source": "phpsys",
        "build_policy": {
            "origin": "phpsys",
            "root": "/opt/phpsys",
            "layout": deepcopy(selection.get("build", {}).get("layout"))
            if isinstance(selection.get("build"), Mapping)
            else None,
            "adopt_existing_distro": False,
        },
        "status": plan_status,
        "version_selection": selection,
        "requested_capabilities": requested,
        "dependencies": dependencies,
        "warnings": sorted(set(warnings)),
        "next_step": "independent_build_and_abi_review" if plan_status == "blocked" else "human_review_before_any_future_apply",
    }
    return validate_plan(plan)
