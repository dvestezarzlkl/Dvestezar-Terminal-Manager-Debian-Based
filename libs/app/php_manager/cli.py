"""Command-line adapter for PHP inventory, profile interchange and local lifecycle."""

import argparse
from collections.abc import Mapping, Sequence
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from libs.JBLibs.managed_fs import ManagedFsError

from .apt_review import read_apt_series, review_module_changes
from .catalog import collect_observed_versions, detect_platform
from .discovery import as_json, discover_php
from .extension_templates import EXTENSIONS, preview_template
from .installation_usage import read_installation_usage, usage_inventory
from .ispconfig_export import ISPConfigExportBlocked, export_installation, render_export_yaml, select_installation
from .managed_install import MANAGED_SERIES, ManagedInstallError
from .planning import DependencyPlanError, build_dependency_plan
from .profiles import SERIES, PhpProfile, load_profile, make_profile, render_profile, source_profile
from .template import TemplateValidationError, default_template_path, load_template


_TARGETS = ("managed", "migrated", *(f"m{series}" for series in MANAGED_SERIES))


def _render_structured(value: object, *, as_yaml: bool) -> str:
    if as_yaml:
        import yaml

        return yaml.safe_dump(value, sort_keys=False, allow_unicode=True).rstrip()
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)


def _series_matches(row: Mapping[str, object], series: str) -> bool:
    version = row.get("version")
    if isinstance(version, str) and version.startswith(series + "."):
        return True
    binary = row.get("binary", row.get("path"))
    return isinstance(binary, str) and Path(binary).name in {
        f"php{series}", f"php-cgi{series}", f"php-fpm{series}",
    }


def _inventory(series: str | None, as_json_output: bool) -> int:
    inventory = discover_php()
    if series is not None:
        for key in ("installations", "unverified_candidates"):
            inventory[key] = [row for row in inventory[key] if _series_matches(row, series)]
    if as_json_output:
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


def _save_profile(profile: PhpProfile, path: Path) -> None:
    """Publish a complete owner-only file without replacing an existing path."""
    path = path.absolute()
    text = render_profile(profile)
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".php-profile-", mode="w", encoding="utf-8", delete=False,
    ) as stage:
        staged = Path(stage.name)
        try:
            stage.write(text)
            stage.flush()
            os.link(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def _export_profile(options: argparse.Namespace, series: str) -> None:
    build = source_profile(options.source_build) if options.source_build else None
    selected = options.enable
    if not selected:
        if build is not None:
            selected = build.extensions
        else:
            snapshot = read_apt_series(series)
            selected = [name for name in EXTENSIONS if snapshot.package(name) in snapshot.installed]
    profile = make_profile(series, selected, name=options.name, build=build)
    if options.profile_output:
        _save_profile(profile, options.profile_output)
    elif options.json:
        print(_render_structured(profile.to_record(), as_yaml=False))
    else:
        print(render_profile(profile), end="")


def _import_profile(options: argparse.Namespace) -> None:
    profile = load_profile(options.import_profile)
    if profile.build is None:
        snapshot = read_apt_series(profile.series)
        installed = {name for name in EXTENSIONS if snapshot.package(name) in snapshot.installed}
        preview = preview_template(profile.template, installed, snapshot.unavailable)
        changes = review_module_changes(
            snapshot, {snapshot.package(name) for name in installed.union(preview.added)},
        ).operations if preview.added else ()
        effects: dict[str, object] = {"apt_simulation": changes}
    else:
        preview = preview_template(profile.template, set(), profile.build.unavailable)
        effects = {"artifact_targets": profile.build.targets, "build_dependencies": profile.build.dependencies}
    if options.profile_output:
        _save_profile(profile, options.profile_output)
    print(_render_structured({
        "schema": "phpsys-profile-preview/v1",
        "profile": profile.to_record(),
        "add": preview.added,
        "already_selected": preview.selected,
        "unavailable": [{"extension": name, "reason": reason.value} for name, reason in preview.unavailable],
        **effects,
    }, as_yaml=options.yaml))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PHP Manager: inventory, profiles and guarded local lifecycle.")
    parser.add_argument("series", nargs="?", help="filter the inventory or export this PHP minor with -l")
    parser.add_argument("--json", action="store_true", help="structured inventory or exported profile")
    parser.add_argument("--yaml", action="store_true", help="format structured command results as YAML")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--plan", metavar="PHP_VERSION", help="dependency plan for a PHP minor")
    actions.add_argument("--export", metavar="INSTALLATION", help="ISPConfig fields, e.g. m8.2 or apt:8.2")
    actions.add_argument("--export-profile", metavar="PHP_VERSION", help="export the declared module/build profile")
    actions.add_argument("--import-profile", type=Path, metavar="YAML", help="validate a profile and preview its additions")
    actions.add_argument("--verify", choices=_TARGETS, help="verify the selected PHP runtime, e.g. m8.5")
    actions.add_argument("--update", choices=_TARGETS, help="review a verified archive for the selected PHP runtime")
    actions.add_argument("--rollback", choices=_TARGETS, help="review the selected PHP runtime's previous build")
    actions.add_argument("--remove", choices=tuple(f"m{series}" for series in MANAGED_SERIES),
                         help="review removal of one independent managed PHP slot, e.g. m8.4")
    parser.add_argument("-l", "--profile-output", type=Path, metavar="YAML", help="write the profile to a new YAML file")
    parser.add_argument("--source-build", metavar="PHP_VERSION", help="export a specific pinned source build")
    parser.add_argument("--name", help="name of the exported profile")
    parser.add_argument("--template", type=Path, default=default_template_path(), help="versioned dependency template")
    parser.add_argument("--allow-legacy", action="store_true", help="explicitly allow a legacy catalog version")
    parser.add_argument("--enable", action="append", default=[], metavar="NAME",
                        help="requested extension for profile export or capability for --plan (repeatable)")
    parser.add_argument("--artifact", type=Path, help="verified CI archive for --update")
    parser.add_argument("--web", metavar="HOST/FILE.PHP", default="", help="local PHP-FPM check, required for migrated PHP")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="review a lifecycle change without activating it (default)")
    mode.add_argument("--apply", action="store_true", help="apply a reviewed local update, rollback or removal")
    return parser


def _lifecycle(options: argparse.Namespace, operation: str, target: str) -> int:
    if os.name != "posix" or os.geteuid() != 0:
        result = {"schema": "phpsys-lifecycle/v1", "status": "blocked", "error": "root_required"}
        print(_render_structured(result, as_yaml=options.yaml))
        return 2

    from .cli_lifecycle import Operation, Target, run
    series = "8.2"
    runtime = target
    if target[1:] in MANAGED_SERIES:
        series, runtime = target[1:], "managed"

    try:
        result = run(Operation(operation), Target(runtime), archive=options.artifact,
                     endpoint=options.web.strip(), apply=options.apply, series=series)
    except (ManagedInstallError, ManagedFsError, OSError, ValueError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        code = str(error) if isinstance(error, ManagedInstallError) else type(error).__name__
        failure = code in {"restored", "rollback_incomplete"}
        result = {
            "schema": "phpsys-lifecycle/v1", "operation": operation, "target": target,
            "status": "failed" if failure else "blocked", "error": code,
        }
        if isinstance(error, ManagedInstallError) and error.detail:
            result["detail"] = error.detail
        print(_render_structured(result, as_yaml=options.yaml))
        return 1 if failure else 2
    print(_render_structured(result, as_yaml=options.yaml))
    return 2 if result["status"] == "blocked" else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    options = parser.parse_args(argv)
    lifecycle = [(command, getattr(options, command)) for command in ("verify", "update", "rollback", "remove")
                 if getattr(options, command) is not None]
    series = options.export_profile or (options.series if options.profile_output and not options.import_profile else None)
    if options.series and (options.plan or options.export or options.export_profile or options.import_profile or lifecycle):
        parser.error("use the PHP series argument only for inventory or -l")
    if (options.series and not SERIES.fullmatch(options.series)) or (series and not SERIES.fullmatch(series)):
        parser.error("use a PHP minor such as 8.2")
    if options.profile_output and not (series or options.import_profile):
        parser.error("-l requires a PHP series, --export-profile or --import-profile")
    if (options.source_build or options.name is not None) and not series:
        parser.error("--source-build and --name require a PHP profile export")
    if options.enable and not (options.plan or series):
        parser.error("--enable requires --plan or a PHP profile export")
    if bool(options.artifact) != bool(options.update):
        parser.error("--update requires --artifact; the other actions do not use it")
    if (options.apply or options.dry_run) and not (options.update or options.rollback or options.remove):
        parser.error("--apply and --dry-run are for --update, --rollback or --remove")
    if options.web and (not lifecycle or options.remove):
        parser.error("--web requires --verify, --update or --rollback")
    if lifecycle and lifecycle[0][1] == "migrated" and not options.web.strip():
        parser.error("migrated PHP requires --web HOST/FILE.PHP")
    if options.json and options.yaml:
        parser.error("choose either --json or --yaml")

    try:
        if lifecycle:
            operation, target = lifecycle[0]
            return _lifecycle(options, operation, target)
        if series:
            _export_profile(options, series)
        elif options.import_profile:
            _import_profile(options)
        elif options.plan or options.export:
            template = load_template(options.template)
            inventory = discover_php()
            if options.plan:
                result = build_dependency_plan(
                    template, options.plan, detect_platform(), collect_observed_versions(inventory),
                    {name: True for name in options.enable}, allow_legacy=options.allow_legacy,
                )
                print(_render_structured(result, as_yaml=options.yaml))
            else:
                result = export_installation(select_installation(inventory, options.export))
                print(render_export_yaml(result) if options.yaml else _render_structured(result, as_yaml=False))
        else:
            return _inventory(options.series, options.json)
    except (TemplateValidationError, DependencyPlanError, ISPConfigExportBlocked, ValueError) as error:
        print(f"PHP Manager: {error}", file=sys.stderr)
        return 2
    except (ManagedFsError, ImportError, OSError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        print(f"PHP Manager operation blocked: {type(error).__name__}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0
