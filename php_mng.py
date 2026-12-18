#!/usr/bin/env python3
"""CLI entrypoint for the read-only phase of sys_apps PHP Manager."""

import argparse
from libs.app.php_manager.discovery import as_json, discover_php


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="PHP Manager (read-only inventory)")
    parser.add_argument("--json", action="store_true", help="structured inventory")
    options = parser.parse_args(argv)
    inventory = discover_php()
    if options.json:
        print(as_json(inventory))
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
