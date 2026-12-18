"""Formatting of runtime start records, without configuring logging."""
import os
from pathlib import Path


def runtime_source() -> str:
    """Use kernel cgroup membership or a terminal, never caller environment."""
    try:
        groups = Path("/proc/self/cgroup").read_text(encoding="utf-8")
        if any(line.partition(":")[2].rpartition(":")[2].endswith("/system.slice/jb-sysapps-hub.service") for line in groups.splitlines()):
            return "systemd"
    except (OSError, UnicodeError):
        pass
    return "terminal" if os.isatty(0) else "unknown"


def start_record(version: str, mode: str) -> str:
    """Format trusted, caller-selected mode and application version."""
    return f"***** Start SysApps version={version} mode={mode} source={runtime_source()} pid={os.getpid()} *****"
