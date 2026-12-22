"""Shared SysApps service controls backed by JBLibs c_service."""

import os
import subprocess
from typing import Callable, Mapping

from libs.JBLibs.c_menu import c_menu_item, onSelReturn
from libs.JBLibs.input import anyKey
from libs.JBLibs.term import cls
from libs.JBLibs.systemdService import ServiceAction, available_service_actions, c_service, c_service_status


def service_items(
    service: c_service,
    status: c_service_status,
    entries: Mapping[ServiceAction, tuple[str, str, Callable[[c_menu_item], onSelReturn | None]]],
    *,
    reload_entry: c_menu_item | None = None,
) -> list[c_menu_item]:
    """Build lifecycle choices with app-provided labels and callbacks."""
    actions = [
        c_menu_item(label, key, callback, data=action)
        for action in available_service_actions(service, status)
        for label, key, callback in (entries[action],)
    ]
    if reload_entry is not None and status.CanReload is True and service.running(status):
        actions.append(reload_entry)
    return actions


def reload_service(service: c_service) -> bool:
    """Reload a running unit when systemd advertises reload support, then read it back."""
    before = service.status()
    if before is None or before.CanReload is not True or not service.running(before):
        return False
    result = subprocess.run(
        ["systemctl", "reload", service.fullName], check=False, timeout=30,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": os.defpath, "LC_ALL": "C"},
    )
    after = service.status()
    return (result.returncode == 0 and after is not None
            and service.running(after) and after.MainPID > 0)


def _journal_command(service: c_service) -> list[str]:
    return ["journalctl", "--no-pager", "--output=short", "--lines=50", f"--unit={service.fullName}"]


def view_service_status(
    service: c_service, *, error: str, sudo: bool = False,
) -> onSelReturn:
    """Display the full systemctl report, including stopped and failed units."""
    command = ["systemctl", "--no-pager", "--full", "status", "--", service.fullName]
    try:
        result = subprocess.run(
            (["sudo", *command] if sudo else command),
            capture_output=True, text=True, errors="replace", timeout=12, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return onSelReturn(err=error)
    # systemctl uses LSB status 3 for a unit that is not running.
    if result.returncode not in (0, 3):
        return onSelReturn(err=error)
    cls()
    print(result.stdout, end="", flush=True)
    anyKey()
    return onSelReturn()


def view_live_service_log(
    service: c_service, *, exit_hint: str, error: str, sudo: bool = False,
) -> onSelReturn:
    """Follow the selected unit in the foreground until Ctrl+C."""
    command = [*_journal_command(service), "--follow"]
    cls()
    print(exit_hint, flush=True)
    try:
        subprocess.run((["sudo", *command] if sudo else command), check=True)
    except KeyboardInterrupt:
        return onSelReturn()
    except (OSError, subprocess.SubprocessError):
        return onSelReturn(err=error)
    return onSelReturn()


def service_journal(service: c_service) -> tuple[str, ...]:
    """Return a bounded, local journal view of the exact selected unit."""
    result = subprocess.run(
        _journal_command(service),
        check=True, timeout=8, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
        env={"PATH": os.defpath, "LC_ALL": "C.UTF-8"},
    )
    return tuple("".join(char for char in line[:500] if char.isprintable())
                 for line in result.stdout.splitlines())
