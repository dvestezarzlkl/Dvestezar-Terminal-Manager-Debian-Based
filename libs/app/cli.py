"""Lightweight command-line entry points for the SysApps bootstrap."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
import os
from pathlib import Path
import sys
from typing import TextIO


class CliAction(str, Enum):
    """Actions handled before the interactive application is initialized."""

    VERSION = "version"
    HELP = "help"
    UPDATE = "update"


def parse_cli_action(args: Sequence[str]) -> CliAction | None:
    """Return the supported bootstrap action for one exact command line."""

    if len(args) != 1:
        return None
    return {
        "-v": CliAction.VERSION,
        "--version": CliAction.VERSION,
        "-h": CliAction.HELP,
        "--help": CliAction.HELP,
        "--update": CliAction.UPDATE,
    }.get(str(args[0]))


def print_cli_version(version: str, *, stream: TextIO | None = None) -> None:
    """Print a stable, script-friendly version line."""

    output = stream or sys.stdout
    output.write(f"sys_apps {str(version).strip()}\n")


def print_cli_help(*, stream: TextIO | None = None) -> None:
    """Print public bootstrap commands without loading the interactive menu."""

    output = stream or sys.stdout
    output.write(
        """Usage: sys_apps [OPTION]

Start SysApps interactive menu when no option is supplied.

Options:
  -v, --version  Show the installed SysApps version and exit.
  -h, --help     Show this help and exit.
      --update   Run the complete SysApps update and exit.
  status --json Read service/mount/instance state without starting the menu.
  status --help Show monitoring and Zabbix collector commands.

The update command uses the configured local update channel and the same
exact-release, submodule, plugin, setup and verification workflow as the menu.
"""
    )


def _run_direct_update(root: Path) -> int:
    """Run the normal guarded updater without importing the interactive menu."""

    if os.geteuid() != 0:
        print("SysApps update requires root privileges.", file=sys.stderr)
        return 1
    if sys.prefix == sys.base_prefix:
        print("SysApps update requires the active venv310 runtime.", file=sys.stderr)
        return 1

    from libs.app.runtime_lock import (
        _scheduled_owner,
        acquire_interactive_lock_with_recovery,
        try_acquire_interactive_lock,
    )

    lock, owner = try_acquire_interactive_lock()
    if lock is None:
        if owner is not None and _scheduled_owner(owner):
            print("SysApps automatic update is running; retry after completion.", file=sys.stderr)
            return 1
        lock = acquire_interactive_lock_with_recovery()
    if lock is None:
        return 1

    try:
        from libs.app import cfg
        from libs.app.self_updater import update_application
        from libs.JBLibs.helper import setLng

        cfg.load()
        setLng(cfg.LANGUAGE)
        report = update_application(root)
        report.print_summary()
        return report.exit_code
    finally:
        lock.close()


def main(args: Sequence[str] | None = None) -> int:
    """Handle the public CLI when invoked with ``python -m libs.app.cli``."""

    values = tuple(sys.argv[1:] if args is None else args)
    if values[:1] == ("status",):
        from libs.app.monitoring.cli import main as status_main
        return status_main(values[1:])
    action = parse_cli_action(values)
    if action is not None:
        from libs.app import cfg
        from libs.app.runtime_log import start_record
        print(start_record(cfg.VERSION, "cli-" + action.value), file=sys.stderr)
    if action is CliAction.VERSION:
        from libs.app import cfg

        print_cli_version(cfg.VERSION)
        return 0
    if action is CliAction.HELP:
        print_cli_help()
        return 0
    if action is CliAction.UPDATE:
        return _run_direct_update(Path(__file__).resolve().parents[2])
    print_cli_help(stream=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
