"""Headless read-only Desired-State commands.

Mutation is intentionally not exposed here yet. The future guarded Apply path
will be enabled only together with concrete registered capability handlers.
"""
from __future__ import annotations

import argparse
import json
import sys

from libs.JBLibs.desired_state import HandlerRegistry

from .desired_state_executor import (
    DesiredStateRunError,
    build_plan_report,
    inspect_document,
    load_document_file,
    plan_public_dict,
    render_plan_text,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sys_apps desired-state",
        description="Validate/inspect/plan a SysApps desired-state document.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate")
    validate.add_argument("path")

    inspect = sub.add_parser("inspect")
    inspect.add_argument("path")
    inspect.add_argument("--device-id", required=True)
    inspect.add_argument("--json", action="store_true")

    plan = sub.add_parser("plan")
    plan.add_argument("path")
    plan.add_argument("--device-id", required=True)
    plan.add_argument("--json", action="store_true")
    return parser


def main(
    args: list[str] | None = None,
    *,
    registry: HandlerRegistry | None = None,
) -> int:
    from libs.app import cfg
    from libs.app.runtime_log import start_record
    print(start_record(cfg.VERSION, "desired-state"), file=sys.stderr)
    parser = _parser()
    ns = parser.parse_args(args)
    try:
        loaded = load_document_file(ns.path)
        if ns.command == "validate":
            print(
                "VALID "
                f"format={loaded.document.format_name} "
                f"version={loaded.document.version} "
                f"sha256={loaded.sha256} "
                f"size={loaded.size_bytes}"
            )
            return 0

        if ns.command == "inspect":
            value = inspect_document(
                loaded,
                device_id=ns.device_id,
            )
            if ns.json:
                print(json.dumps(value, indent=2, sort_keys=True))
            else:
                print(
                    f"Desired-State inspect for {value['device_id']}: "
                    f"{len(value['operations'])} matching operation(s)"
                )
                print(f"Source: {value['source']}")
                print(f"SHA-256: {value['sha256']}")
                for operation in value["operations"]:
                    print(
                        f"- {operation['id']}: "
                        f"{operation['capability']}.{operation['action']} "
                        f"{operation['subject']}".rstrip()
                    )
            return 0

        if registry is None:
            from libs.app.desired_state_registry import build_registry
            active_registry = build_registry()
        else:
            active_registry = registry
        report = build_plan_report(
            loaded,
            registry=active_registry,
            device_id=ns.device_id,
        )
        if ns.json:
            print(json.dumps(plan_public_dict(report), indent=2, sort_keys=True))
        else:
            print(render_plan_text(report))
        return 0
    except Exception as exc:
        print(f"Desired-State error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
