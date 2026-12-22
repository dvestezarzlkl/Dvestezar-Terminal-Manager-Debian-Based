#!/usr/bin/env python3
"""CLI entrypoint for the read-only phase of sys_apps PHP Manager."""

import argparse
import json
from pathlib import Path
import sys

from libs.app.php_manager.catalog import collect_observed_versions, detect_platform
from libs.app.php_manager.discovery import as_json, discover_php
from libs.app.php_manager.installation_usage import read_installation_usage, usage_inventory
from libs.app.php_manager.ispconfig_export import (
    ISPConfigExportBlocked,
    build_ispconfig_export,
    render_export_yaml,
)
from libs.app.php_manager.planning import DependencyPlanError, build_dependency_plan
from libs.app.php_manager.template import (
    TemplateValidationError,
    default_template_path,
    load_template,
)


def _render_structured(value, *, as_yaml: bool) -> str:
    if as_yaml:
        try:
            import yaml
        except ImportError as exc:
            raise TemplateValidationError("PyYAML_is_required_for_yaml_output") from exc
        return yaml.safe_dump(value, sort_keys=False, allow_unicode=True)
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="PHP Manager (read-only inventory)")
    parser.add_argument("--json", action="store_true", help="structured inventory")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--plan", metavar="PHP_VERSION", help="dependency plan for one PHP minor")
    actions.add_argument("--export", metavar="PHP_VERSION", help="read-only ISPConfig export for one PHP minor")
    parser.add_argument(
        "--template",
        type=Path,
        default=default_template_path(),
        help="versioned YAML capability template",
    )
    parser.add_argument("--allow-legacy", action="store_true", help="explicitly allow a legacy catalog version")
    parser.add_argument(
        "--enable",
        action="append",
        default=[],
        metavar="CAPABILITY",
        help="enable a template capability in --plan (repeatable)",
    )
    parser.add_argument("--yaml", action="store_true", help="emit YAML for --plan or --export")
    options = parser.parse_args(argv)
    if options.plan or options.export:
        try:
            template = load_template(options.template)
            inventory = discover_php()
            platform = detect_platform()
            observed = collect_observed_versions(inventory)
            if options.plan:
                result = build_dependency_plan(
                    template,
                    options.plan,
                    platform,
                    observed,
                    {name: True for name in options.enable},
                    allow_legacy=options.allow_legacy,
                )
                print(_render_structured(result, as_yaml=options.yaml))
            else:
                result = build_ispconfig_export(inventory, options.export)
                print(render_export_yaml(result) if options.yaml else _render_structured(result, as_yaml=False))
            return 0
        except (TemplateValidationError, DependencyPlanError, ISPConfigExportBlocked, ValueError) as exc:
            print(f"PHP Manager read-only operation blocked: {exc}", file=sys.stderr)
            return 2

    inventory = discover_php()
    if options.json:
        print(as_json(usage_inventory(inventory, read_installation_usage(inventory))))
    else:
        for item in inventory["installations"]:
            state = item.get("version", item.get("error", "unknown"))
            print(f'{item["sapi"]} {item["binary"]}: {state}')
        for item in inventory["unverified_candidates"]:
            print(
                f'{item["sapi"]} {item["path"]}: '
                f'unverified ({item["trust_reason"]})'
            )
        if not inventory["installations"] and not inventory["unverified_candidates"]:
            print("No PHP CLI installations discovered.")
        print(f'ISPConfig: {inventory["ispconfig"]["state"]}')
        if inventory["services"]:
            active_services = sum(
                item.get("state") == "active" for item in inventory["services"]
            )
            print(
                f'PHP-FPM services observed: {len(inventory["services"])} '
                f'(active: {active_services})'
            )
        if inventory["pools"]:
            print(f'PHP-FPM pools observed: {len(inventory["pools"])}')
        usage = inventory["ispconfig"].get("web_pool_usage", {})
        if usage.get("state") == "collected":
            print(
                "ISPConfig PHP usage groups: "
                f'{len(usage.get("by_server_php_id", {}))}'
            )
        elif usage.get("state") == "unknown":
            print("ISPConfig PHP usage: unknown")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
