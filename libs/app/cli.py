"""Lightweight command-line entry points for the SysApps bootstrap."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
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

The update command uses the configured local update channel and the same
exact-release, submodule, plugin, setup and verification workflow as the menu.
"""
    )
