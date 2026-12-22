"""Verify the loaded primary configuration for one PHP installation and SAPI."""

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import subprocess

from .discovery import (
    DEFAULT_MANAGED_ROOT, DEFAULT_TRUSTED_SYSTEM_ROOTS, _candidate, _fastcgi_ini,
    _ini_output, _installed_dpkg_package, _is_executable, _run,
)
from .fpm_service import verify_fpm
from .installation_usage import InstallationView
from .managed_inventory import _protected, read_managed_builds


@dataclass(frozen=True)
class PhpIniTarget:
    """One observed binary and its main configuration file."""

    binary: Path
    config: Path


def observed_ini(view: InstallationView, sapi: str) -> PhpIniTarget | None:
    """Return one pair for the selected installation; ambiguous paths stay unavailable."""
    choices = set()
    for row in view.binaries:
        if row.get("sapi") != sapi or row.get("status") != "observed":
            continue
        binary = row.get("canonical_binary") or row.get("binary")
        config = row.get("ini", {}).get("Loaded Configuration File")
        if not (isinstance(binary, str) and binary.startswith("/") and isinstance(config, str)
                and config.startswith("/") and config.isprintable()):
            return None
        choices.add(PhpIniTarget(Path(binary), Path(config)))
    return next(iter(choices)) if len(choices) == 1 else None


def verify_loaded_ini(view: InstallationView, sapi: str, target: PhpIniTarget) -> bool:
    """Recheck the chosen binary and SAPI's loaded file before a root editor may open it."""
    if observed_ini(view, sapi) != target:
        return False
    try:
        if not _protected(target.config, stat.S_IFREG):
            return False
        ini_override: tuple[str, ...] = ()
        if sapi == "fpm":
            units = {row["unit"] for row in view.services}
            service = verify_fpm(view, next(iter(units))) if len(units) == 1 else None
            if service is None or service.binary != target.binary:
                return False
            if service.ini is not None:
                ini_override = ("-c", str(service.ini))
            elif service.status.MainPID > 0:
                # The running master can override PHP's default search path.
                with Path(f"/proc/{service.status.MainPID}/environ").open("rb") as environ:
                    data = environ.read(131_073)
                if len(data) > 131_072:
                    return False
                phprc = next((value[6:] for value in data.split(b"\x00") if value.startswith(b"PHPRC=")), b"")
                if phprc:
                    if not phprc.startswith(b"/"):
                        return False
                    ini_override = ("-c", os.fsdecode(phprc))
        elif view.managed:
            if sapi != "cli" or not any(
                build.version in view.builds and build.prefix / "bin/php" == target.binary
                for build in read_managed_builds()
            ):
                return False
        else:
            candidate = _candidate(
                str(target.binary), "selected_ini",
                trusted_system_roots=DEFAULT_TRUSTED_SYSTEM_ROOTS, managed_root=DEFAULT_MANAGED_ROOT,
                package_lookup=_installed_dpkg_package, executable_checker=_is_executable,
            )
            if not candidate.trusted or candidate.sapi != sapi or Path(candidate.canonical_path) != target.binary:
                return False

        arguments = {"cli": ("--ini",), "fpm": ("-i",), "cgi": ("-q", "-i")}[sapi]
        output = _run(str(target.binary), *ini_override, *arguments)
        if output.returncode:
            return False
        found = _ini_output(output.stdout) if sapi == "cli" else _fastcgi_ini(output.stdout, sapi)
        return found.get("Loaded Configuration File") == str(target.config)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
