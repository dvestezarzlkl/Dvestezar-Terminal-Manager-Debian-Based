"""Bind a PHP installation to its exact, locally verified FPM unit."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import subprocess

from libs.JBLibs.systemdService import c_service, c_service_status

from .discovery import _installed_dpkg_package
from .installation_usage import InstallationView
from .managed_inventory import read_managed_builds


_SERIES = re.compile(r"[1-9][0-9]?\.[0-9]{1,2}")


@dataclass(frozen=True)
class VerifiedFpm:
    """The live unit and the PHP-FPM binary/configuration it is configured to run."""

    service: c_service
    status: c_service_status
    origin: str
    binary: Path
    config: Path
    ini: Path | None

    @property
    def identity(self) -> tuple[str, str, str, str]:
        return self.service.fullName, self.origin, self.status.FragmentPath, self.status.ExecStart

    def validate_config(self) -> bool:
        """Test the exact FPM and optional ini paths without starting a service."""
        return validate_fpm_config(self.binary, self.config, self.ini)


def validate_fpm_config(binary: Path, config: Path, ini: Path | None = None) -> bool:
    """Test FPM configuration for both staged and installed runtimes."""
    command = [str(binary), "-t", "--fpm-config", str(config)]
    if ini is not None:
        command.extend(("-c", str(ini)))
    result = subprocess.run(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": os.defpath, "LC_ALL": "C"}, timeout=12, check=False,
    )
    return result.returncode == 0


def _execution_config(
    status: c_service_status, binary: Path, config: Path, ini: Path,
) -> tuple[bool, Path | None]:
    # Validate the effective systemd ExecStart record without executing it.
    raw = re.fullmatch(r"\{\s*path=([^;]+);\s*argv\[\]=([^;]+);[^{}]*\}", (status.ExecStart or "").strip())
    if raw is None or raw[1].strip() != str(binary):
        return False, None
    try:
        executable, *arguments = shlex.split(raw[2])
    except ValueError:
        return False, None
    if executable != str(binary):
        return False, None
    configured = False
    explicit_ini = None
    while arguments:
        option = arguments.pop(0)
        if option in ("--nodaemonize", "--force-stderr", "-F", "-O"):
            continue
        if "=" in option:
            option, value = option.split("=", 1)
        elif arguments:
            value = arguments.pop(0)
        else:
            return False, None
        if option in ("--fpm-config", "-y") and not configured and Path(value) == config:
            configured = True
        elif option in ("--php-ini", "-c") and explicit_ini is None and Path(value) == ini:
            explicit_ini = ini
        else:
            return False, None
    return configured, explicit_ini


def verify_fpm(view: InstallationView, unit: str) -> VerifiedFpm | None:
    """Accept an exact installed package unit or a unit backed by a managed receipt."""
    if not _SERIES.fullmatch(view.series) or not any(row.get("unit") == unit for row in view.services):
        return None
    if view.managed:
        build = next((build for build in read_managed_builds()
                      if build.unit == unit and build.version in view.builds), None)
        if build is None:
            return None
        binary = build.prefix / "sbin/php-fpm"
        config = build.prefix / "etc/php-fpm.conf"
        ini = build.prefix / "etc/php.ini"
        unitfiles = (build.unit_file,)
        origin = "managed"
    else:
        package = f"php{view.series}-fpm"
        if unit != f"{package}.service":
            return None
        binary = Path("/usr/sbin") / f"php-fpm{view.series}"
        config = Path("/etc/php") / view.series / "fpm/php-fpm.conf"
        ini = config.with_name("php.ini")
        unitfiles = tuple(Path(root) / unit for root in ("/lib/systemd/system", "/usr/lib/systemd/system"))
        binary_owner = _installed_dpkg_package(binary)
        if binary_owner is None or binary_owner.package != package:
            return None
        if not any((owner := _installed_dpkg_package(path)) and owner.package == package for path in unitfiles):
            return None
        origin = "apt"
        if view.series == "8.2":
            from .apt_transition import FPM, INI, active_transition, transition_present
            from .managed_install import ManagedInstallError
            from libs.JBLibs.managed_fs import ManagedFsError
            try:
                if transition_present():
                    active_transition()
                    binary, ini, origin = FPM, INI, "apt-transition"
            except (ManagedInstallError, ManagedFsError, OSError):
                return None
    service = c_service(unit)
    status = service.status()
    if (status is None or status.Id != unit or status.LoadState != "loaded"
            or not status.FragmentPath or not Path(status.FragmentPath).is_absolute()
            or Path(status.FragmentPath).resolve() not in {path.resolve() for path in unitfiles}):
        return None
    matches, explicit_ini = _execution_config(status, binary, config, ini)
    if origin == "apt-transition" and explicit_ini != ini:
        return None
    return VerifiedFpm(service, status, origin, binary, config, explicit_ini) if matches else None
