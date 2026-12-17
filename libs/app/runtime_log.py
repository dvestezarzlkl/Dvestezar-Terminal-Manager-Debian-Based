"""Formatting of runtime start records, without configuring logging."""
import os


def start_record(version: str, mode: str) -> str:
    """Format trusted, caller-selected mode and application version."""
    return f"***** Start SysApps version={version} mode={mode} source=unknown pid={os.getpid()} *****"
