"""Local OS identity shared by Hub and headless monitoring; never generates IDs."""

from __future__ import annotations

from pathlib import Path

from libs.JBLibs.machine_info import c_machine_info


def read_machine_id(machine: c_machine_info | None = None) -> str:
    """Use loaded SysApps machine information, then the same OS machine-id."""
    value = str(getattr(machine, "machine_id", "") or "").strip()
    if value:
        return value
    try:
        return Path("/etc/machine-id").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""
